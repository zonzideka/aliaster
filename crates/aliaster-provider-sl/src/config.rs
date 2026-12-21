//! Non-secret SimpleLogin session settings.
//!
//! `SIMPLELOGIN_API_KEY` is intentionally not read here. The key comes from
//! a [`aliaster_core::SecretSource`].

use aliaster_core::{AliasterError, ErrorCode};
use std::path::{Path, PathBuf};

pub const DEFAULT_BASE_URL: &str = "https://app.simplelogin.io";

const LOOPBACK_HOSTS: &[&str] = &["127.0.0.1", "localhost"];

/// Operator settings for one SimpleLogin session. No credential bytes.
#[derive(Debug, Clone)]
pub struct SessionSettings {
    pub base_url: String,
    pub domain_allowlist: Vec<String>,
    pub readonly: bool,
    /// When set, the session is read-only and the allowlist does not apply
    /// to enumeration. Writes stay denied.
    pub discovery: bool,
    pub audit_log_path: PathBuf,
}

impl SessionSettings {
    /// Build settings from non-secret environment entries.
    ///
    /// Recognized names: `SIMPLELOGIN_BASE_URL`, `ALIASTER_DOMAIN_ALLOWLIST`,
    /// `ALIASTER_READONLY`, `ALIASTER_AUDIT_LOG`, `XDG_DATA_HOME`.
    /// An empty allowlist is deny-all. An empty readonly value is off.
    pub fn from_entries<'a>(
        entries: impl IntoIterator<Item = (&'a str, &'a str)>,
        fallback_audit_log: &Path,
    ) -> Result<Self, AliasterError> {
        let mut base_url = None;
        let mut allowlist = None;
        let mut readonly = None;
        let mut audit = None;
        let mut xdg = None;
        for (key, value) in entries {
            match key {
                "SIMPLELOGIN_BASE_URL" => base_url = Some(value.to_string()),
                "ALIASTER_DOMAIN_ALLOWLIST" => allowlist = Some(value.to_string()),
                "ALIASTER_READONLY" => readonly = Some(value.to_string()),
                "ALIASTER_AUDIT_LOG" => audit = Some(value.to_string()),
                "XDG_DATA_HOME" => xdg = Some(value.to_string()),
                _ => {}
            }
        }
        let base = base_url.unwrap_or_else(|| DEFAULT_BASE_URL.to_string());
        let audit_log_path = match audit {
            Some(path) if !path.trim().is_empty() => PathBuf::from(path.trim()),
            _ => default_audit_path(xdg.as_deref(), fallback_audit_log),
        };
        Ok(Self {
            base_url: validate_base_url(base.trim())?,
            domain_allowlist: parse_allowlist(allowlist.as_deref().unwrap_or("")),
            readonly: readonly.as_deref().is_some_and(parse_readonly),
            discovery: false,
            audit_log_path,
        })
    }
}

fn default_audit_path(xdg: Option<&str>, fallback: &Path) -> PathBuf {
    if let Some(xdg) = xdg.map(str::trim).filter(|value| !value.is_empty()) {
        return PathBuf::from(xdg).join("aliaster").join("audit.jsonl");
    }
    fallback.to_path_buf()
}

/// `1`, `true`, `yes`, and `on` (any case) turn readonly mode on.
pub fn parse_readonly(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Comma-separated domains. Blank input is deny-all. Order is preserved.
pub fn parse_allowlist(raw: &str) -> Vec<String> {
    let mut domains = Vec::new();
    for part in raw.split(',') {
        let domain = part.trim().trim_start_matches('@').to_ascii_lowercase();
        if domain.is_empty() || domains.iter().any(|seen| seen == &domain) {
            continue;
        }
        domains.push(domain);
    }
    domains
}

pub(crate) fn validate_base_url(url: &str) -> Result<String, AliasterError> {
    let cleaned = url.trim().trim_end_matches('/');
    if cleaned.is_empty() {
        return Err(base_url_error());
    }
    let Some((scheme, rest)) = cleaned.split_once("://") else {
        return Err(base_url_error());
    };
    if rest.is_empty() || rest.contains('@') {
        // Userinfo would put a credential in the URL. Reject without echoing it.
        return Err(base_url_error());
    }
    let host_port = rest.split('/').next().unwrap_or("");
    let host = host_port
        .rsplit_once(':')
        .map(|(host, port)| {
            if port.chars().all(|ch| ch.is_ascii_digit()) {
                host
            } else {
                host_port
            }
        })
        .unwrap_or(host_port);
    let host = host.trim().to_ascii_lowercase();
    if host.is_empty() {
        return Err(base_url_error());
    }
    let scheme = scheme.to_ascii_lowercase();
    if scheme == "https" || (scheme == "http" && LOOPBACK_HOSTS.contains(&host.as_str())) {
        return Ok(cleaned.to_string());
    }
    Err(base_url_error())
}

fn base_url_error() -> AliasterError {
    AliasterError::new(
        ErrorCode::IdentityConfigError,
        "SIMPLELOGIN_BASE_URL must be an absolute https URL (http:// is only allowed for localhost / 127.0.0.1)",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_blank_is_deny_all_and_readonly_recognizes_one() {
        assert!(parse_allowlist("").is_empty());
        assert!(parse_allowlist(" , ").is_empty());
        assert_eq!(
            parse_allowlist(" Example.TEST, @example.test, other.test "),
            vec!["example.test".to_string(), "other.test".to_string()]
        );
        assert!(parse_readonly("1"));
        assert!(parse_readonly(" YES "));
        assert!(!parse_readonly(""));
        assert!(!parse_readonly("0"));
    }

    #[test]
    fn base_url_allows_https_and_loopback_only() {
        assert!(validate_base_url("https://app.simplelogin.io").is_ok());
        assert!(validate_base_url("http://127.0.0.1:9").is_ok());
        assert!(validate_base_url("http://localhost:9").is_ok());
        assert!(validate_base_url("http://example.test").is_err());
        assert!(validate_base_url("http://user:secret@127.0.0.1").is_err());
        let err = validate_base_url("http://user:secret@127.0.0.1").unwrap_err();
        assert!(!err.message.contains("secret"));
    }
}
