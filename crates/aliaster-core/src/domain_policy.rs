//! SimpleLogin session domain allowlist and readonly guard.
//!
//! This is the control-plane policy exercised by `tests/test_policy.py`,
//! distinct from the identities.yaml `policy:` document.

use crate::error::{AliasterError, ErrorCode};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasRecord {
    pub email: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainPolicy {
    allowlist: Vec<String>,
    pub readonly: bool,
}

impl DomainPolicy {
    pub fn new(allowlist: impl IntoIterator<Item = impl AsRef<str>>, readonly: bool) -> Self {
        let allowlist = allowlist
            .into_iter()
            .map(|domain| {
                domain
                    .as_ref()
                    .trim()
                    .trim_start_matches('@')
                    .to_lowercase()
            })
            .collect();
        Self {
            allowlist,
            readonly,
        }
    }

    pub fn is_allowed(&self, email: &str) -> bool {
        domain_of(email)
            .map(|domain| self.allowlist.iter().any(|item| item == &domain))
            .unwrap_or(false)
    }

    pub fn assert_alias_allowed(&self, email: &str) -> Result<(), AliasterError> {
        let domain = domain_of(email)?;
        if self.allowlist.iter().any(|item| item == &domain) {
            Ok(())
        } else {
            Err(self.outside("refused", email, &domain))
        }
    }

    pub fn assert_domain_allowed(&self, domain: &str) -> Result<(), AliasterError> {
        let cleaned = domain.trim().trim_start_matches('@').to_lowercase();
        if self.allowlist.iter().any(|item| item == &cleaned) {
            Ok(())
        } else {
            Err(self.outside("refused domain", &cleaned, &cleaned))
        }
    }

    pub fn assert_writable(&self, action: &str) -> Result<(), AliasterError> {
        if self.readonly {
            Err(AliasterError::new(
                ErrorCode::PolicyDenied,
                format!("write blocked in readonly mode: {action}"),
            ))
        } else {
            Ok(())
        }
    }

    pub fn filter_aliases(&self, aliases: &[AliasRecord]) -> Vec<AliasRecord> {
        aliases
            .iter()
            .filter(|alias| self.is_allowed(&alias.email))
            .cloned()
            .collect()
    }

    fn outside(&self, prefix: &str, subject: &str, domain: &str) -> AliasterError {
        let allowed = if self.allowlist.is_empty() {
            "(empty)".to_string()
        } else {
            self.allowlist.join(", ")
        };
        let message = if prefix == "refused domain" {
            format!("refused domain {subject}: outside the allowlist ({allowed})")
        } else {
            format!("refused {subject}: domain {domain} is outside the allowlist ({allowed})")
        };
        AliasterError::new(ErrorCode::PolicyDenied, message)
    }
}

fn domain_of(email: &str) -> Result<String, AliasterError> {
    let Some((_, domain)) = email.rsplit_once('@') else {
        return Err(AliasterError::new(
            ErrorCode::PolicyDenied,
            format!("not an email address: {email}"),
        ));
    };
    let domain = domain.trim().to_lowercase();
    if domain.is_empty() {
        return Err(AliasterError::new(
            ErrorCode::PolicyDenied,
            format!("not an email address: {email}"),
        ));
    }
    Ok(domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_and_readonly_match_python_policy_tests() {
        let policy = DomainPolicy::new(["example.edu"], false);
        let err = policy
            .assert_alias_allowed("someone@gmail.com")
            .unwrap_err();
        assert!(err.message.contains("outside the allowlist"));
        policy.assert_alias_allowed("x@example.edu").unwrap();
        policy.assert_alias_allowed("X@example.edu").unwrap();

        let empty = DomainPolicy::new(Vec::<String>::new(), false);
        assert!(empty
            .assert_alias_allowed("x@example.edu")
            .unwrap_err()
            .message
            .contains("allowlist"));
        assert!(empty
            .assert_domain_allowed("example.edu")
            .unwrap_err()
            .message
            .contains("allowlist"));
        assert!(empty
            .filter_aliases(&[AliasRecord {
                email: "x@example.edu".to_string(),
            }])
            .is_empty());

        let kept = policy.filter_aliases(&[
            AliasRecord {
                email: "x@example.edu".to_string(),
            },
            AliasRecord {
                email: "y@simplelogin.co".to_string(),
            },
            AliasRecord {
                email: "not-an-email".to_string(),
            },
        ]);
        assert_eq!(
            kept.iter()
                .map(|item| item.email.as_str())
                .collect::<Vec<_>>(),
            vec!["x@example.edu"]
        );

        let readonly = DomainPolicy::new(["example.edu"], true);
        assert!(readonly
            .assert_writable("alias.toggle")
            .unwrap_err()
            .message
            .contains("readonly"));
        assert!(readonly
            .assert_writable("contact.create")
            .unwrap_err()
            .message
            .contains("readonly"));
        DomainPolicy::new(["example.edu"], false)
            .assert_writable("contact.create")
            .unwrap();
    }
}
