//! Three-layer reverse-alias filter (PR-04) with public-alias masking (D9).

use regex::Regex;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::sync::LazyLock;

/// Environment variable whose domains join layer 2 (`learned_domains`).
pub const TRANSPORT_DOMAINS_ENV: &str = "ALIASTER_TRANSPORT_DOMAINS";

/// Static SimpleLogin relay domains. Layer 1.
pub const SIMPLELOGIN_RELAY_DOMAINS: &[&str] = &[
    "simplelogin.co",
    "simplelogin.net",
    "simplelogin.io",
    "simplelogin.com",
    "slmails.com",
];

/// Non-domain leak needles. Relay domains are matched separately so a
/// whitelisted public alias can be masked before the bare-domain scan.
pub const LEAK_KEYWORDS: &[&str] = &[
    "refresh_token",
    "access_token",
    "oauth",
    "ya29.",
    "reverse_alias",
    "reverse-alias",
    "prepare_send",
    "alias_id",
    "client_secret",
    "begin private",
];

const WHITELIST_PLACEHOLDER: &str = "[WHITELISTED_ALIAS]";

/// Local parts use the full RFC 5322 atext set plus `.`. Domain labels may
/// contain hyphens, including punycode (`xn--p1ai`); a letters-only TLD would
/// stop at `hop@relay.xn` and miss the configured transport domain.
static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)[A-Z0-9!#$%&'*+/=?^_`{|}~.\-]+@(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z0-9][A-Z0-9-]{0,61}[A-Z0-9]"#,
    )
    .expect("email regex")
});

/// SHA-256 of `lower(trim(addr))`, matching the `transport_addresses.digest` key.
pub fn address_digest(addr: &str) -> [u8; 32] {
    let normalized = addr.trim().to_lowercase();
    let hash = Sha256::digest(normalized.as_bytes());
    let mut out = [0_u8; 32];
    out.copy_from_slice(&hash);
    out
}

/// Parse `ALIASTER_TRANSPORT_DOMAINS` (comma or whitespace separated).
pub fn parse_transport_domains(raw: &str) -> BTreeSet<String> {
    raw.split(|ch: char| ch == ',' || ch == ';' || ch.is_whitespace())
        .filter_map(normalize_domain_token)
        .collect()
}

fn normalize_domain_token(raw: &str) -> Option<String> {
    let text = raw
        .trim()
        .trim_start_matches('@')
        .trim_end_matches('.')
        .to_lowercase();
    if text.is_empty() || text.contains(' ') || text.contains('/') || text.contains('@') {
        return None;
    }
    let labels: Vec<&str> = text.split('.').collect();
    if labels
        .iter()
        .any(|label| label.is_empty() || label.starts_with('-') || label.ends_with('-'))
    {
        return None;
    }
    Some(text)
}

/// Layered classifier for reverse aliases and other transport addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportAddressFilter {
    /// Layer 1: static relay domains.
    pub relay_domains: BTreeSet<String>,
    /// Layer 2: learned domains, including `ALIASTER_TRANSPORT_DOMAINS`.
    pub learned_domains: BTreeSet<String>,
    /// Layer 3: `sha256(lower(trim(addr)))` digests.
    pub address_digests: BTreeSet<[u8; 32]>,
    /// Registered public aliases. Always preserved.
    pub identity_aliases: BTreeSet<String>,
}

impl TransportAddressFilter {
    pub fn new(
        learned_domains: impl IntoIterator<Item = impl AsRef<str>>,
        address_digests: impl IntoIterator<Item = [u8; 32]>,
        identity_aliases: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Self {
        Self {
            relay_domains: static_relay_domains(),
            learned_domains: domain_set(learned_domains),
            address_digests: address_digests.into_iter().collect(),
            identity_aliases: alias_set(identity_aliases),
        }
    }

    /// Add domains from an `ALIASTER_TRANSPORT_DOMAINS` value. `None` adds nothing.
    pub fn with_transport_domains(mut self, configured: Option<&str>) -> Self {
        if let Some(raw) = configured {
            self.learned_domains.extend(parse_transport_domains(raw));
        }
        self
    }

    pub fn is_whitelisted(&self, addr: &str) -> bool {
        let lower = addr.trim().to_lowercase();
        self.identity_aliases.contains(&lower)
    }

    /// Public aliases return false even when their domain is a relay or learned domain.
    pub fn is_transport_address(&self, addr: &str) -> bool {
        let lower = addr.trim().to_lowercase();
        if lower.is_empty() {
            return true;
        }
        if self.identity_aliases.contains(&lower) {
            return false;
        }
        if contains_leak_keyword(&lower) || contains_relay_domain(&lower, &self.relay_domains) {
            return true;
        }
        let Some((_, domain)) = split_email(&lower) else {
            return true;
        };
        if self.address_digests.contains(&address_digest(&lower)) {
            return true;
        }
        domain_in_set(domain, &self.relay_domains) || domain_in_set(domain, &self.learned_domains)
    }

    /// Scrub one free-text field. `None` means the field must be omitted or null.
    /// A clean value is returned with the whitelisted public alias intact.
    pub fn scrub_text(&self, value: &str) -> Option<String> {
        let text = value.trim();
        if text.is_empty() || self.leaks_in_text(text) {
            None
        } else {
            Some(text.to_string())
        }
    }

    pub fn scrub_labels(&self, labels: &[impl AsRef<str>]) -> Vec<String> {
        labels
            .iter()
            .filter_map(|label| self.scrub_text(label.as_ref()))
            .collect()
    }

    /// Drop transport addresses. When one was removed and `bound_recipient` is
    /// a non-transport address, that external recipient is kept in its place.
    pub fn scrub_participants(
        &self,
        participants: &[impl AsRef<str>],
        bound_recipient: Option<&str>,
    ) -> Vec<String> {
        let mut kept = Vec::new();
        let mut saw_transport = false;
        for participant in participants {
            match self.scrub_text(participant.as_ref()) {
                Some(clean) => push_unique(&mut kept, clean),
                None => saw_transport = true,
            }
        }
        if saw_transport {
            if let Some(recipient) = bound_recipient {
                if self.scrub_text(recipient).is_some() {
                    push_unique(&mut kept, recipient.trim().to_string());
                }
            }
        }
        kept
    }

    /// Scrub string fields in an Agent JSON value. Forbidden keys are left in
    /// place so [`crate::assert_agent_payload`] still fails closed on them.
    pub fn scrub_value(&self, value: &Value) -> Value {
        match value {
            Value::Object(map) => {
                let mut out = Map::new();
                for (key, item) in map {
                    let scrubbed = if key == "participants" {
                        self.scrub_participant_value(item)
                    } else if key == "labels" {
                        self.scrub_label_value(item)
                    } else if let Value::String(text) = item {
                        match self.scrub_text(text) {
                            Some(clean) => Value::String(clean),
                            None => Value::Null,
                        }
                    } else {
                        self.scrub_value(item)
                    };
                    out.insert(key.clone(), scrubbed);
                }
                Value::Object(out)
            }
            Value::Array(items) => {
                Value::Array(items.iter().map(|item| self.scrub_value(item)).collect())
            }
            Value::String(text) => match self.scrub_text(text) {
                Some(clean) => Value::String(clean),
                None => Value::Null,
            },
            other => other.clone(),
        }
    }

    pub(crate) fn leaks_in_text(&self, text: &str) -> bool {
        let emails = extract_emails(text);
        if emails.iter().any(|email| self.is_transport_address(email)) {
            return true;
        }
        let masked = self.mask_aliases(text, &emails);
        let lowered = masked.to_lowercase();
        contains_leak_keyword(&lowered) || contains_relay_domain(&lowered, &self.relay_domains)
    }

    fn mask_aliases(&self, text: &str, emails: &[String]) -> String {
        let mut needles: Vec<&str> = emails
            .iter()
            .map(String::as_str)
            .filter(|email| self.is_whitelisted(email))
            .collect();
        needles.sort_by_key(|email| std::cmp::Reverse(email.len()));
        needles.dedup();
        let mut masked = text.to_string();
        for email in needles {
            masked = replace_bounded(&masked, email, WHITELIST_PLACEHOLDER);
        }
        masked
    }

    fn scrub_participant_value(&self, value: &Value) -> Value {
        let Some(items) = value.as_array() else {
            return self.scrub_value(value);
        };
        let texts: Vec<String> = items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect();
        let kept = self.scrub_participants(&texts, None);
        Value::Array(kept.into_iter().map(Value::String).collect())
    }

    fn scrub_label_value(&self, value: &Value) -> Value {
        let Some(items) = value.as_array() else {
            return self.scrub_value(value);
        };
        let texts: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
        Value::Array(
            self.scrub_labels(&texts)
                .into_iter()
                .map(Value::String)
                .collect(),
        )
    }
}

pub fn static_relay_domains() -> BTreeSet<String> {
    SIMPLELOGIN_RELAY_DOMAINS
        .iter()
        .map(|domain| (*domain).to_string())
        .collect()
}

pub fn extract_emails(text: &str) -> Vec<String> {
    EMAIL_RE
        .find_iter(text)
        .map(|matched| {
            let start = expand_local_start(text, matched.start());
            let end = expand_domain_end(text, matched.end());
            text[start..end].to_string()
        })
        .collect()
}

/// `true` for characters that can continue an unquoted local part.
fn is_local_atom(ch: char) -> bool {
    ch.is_ascii_alphanumeric()
        || matches!(
            ch,
            '!' | '#'
                | '$'
                | '%'
                | '&'
                | '\''
                | '*'
                | '+'
                | '-'
                | '/'
                | '='
                | '?'
                | '^'
                | '_'
                | '`'
                | '{'
                | '|'
                | '}'
                | '~'
                | '.'
        )
}

/// Walk left so a whitelisted alias is not taken as the suffix of a longer address.
fn expand_local_start(text: &str, start: usize) -> usize {
    let mut start = start;
    while start > 0 {
        let prev = text[..start]
            .chars()
            .next_back()
            .expect("start is a char boundary");
        if !is_local_atom(prev) {
            break;
        }
        start -= prev.len_utf8();
    }
    start
}

fn token_bounds(text: &str, start: usize, end: usize) -> bool {
    let left_ok = start == 0
        || !is_local_atom(
            text[..start]
                .chars()
                .next_back()
                .expect("start is a char boundary"),
        );
    left_ok && token_end(text, end)
}

/// Extend a match through a domain the pattern stopped inside of, such as
/// the rest of a punycode label. Sentence punctuation is not consumed.
fn expand_domain_end(text: &str, end: usize) -> usize {
    let bytes = text.as_bytes();
    let mut end = end;
    while end < bytes.len() {
        let next = bytes[end];
        if next.is_ascii_alphanumeric() || next == b'-' {
            end += 1;
            continue;
        }
        if next == b'.'
            && bytes
                .get(end + 1)
                .is_some_and(|ch| ch.is_ascii_alphanumeric())
        {
            end += 1;
            continue;
        }
        break;
    }
    end
}

/// The right edge is a domain boundary. `!`, `?`, and a sentence period end
/// the address; another label or a hyphen inside a punycode label does not.
fn token_end(text: &str, end: usize) -> bool {
    let bytes = text.as_bytes();
    let Some(&next) = bytes.get(end) else {
        return true;
    };
    if next.is_ascii_alphanumeric() || next == b'-' {
        return false;
    }
    if next == b'.' {
        return !bytes
            .get(end + 1)
            .is_some_and(|ch| ch.is_ascii_alphanumeric());
    }
    true
}

fn replace_bounded(text: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(relative) = text[cursor..].find(needle) {
        let start = cursor + relative;
        let end = start + needle.len();
        out.push_str(&text[cursor..start]);
        if token_bounds(text, start, end) {
            out.push_str(replacement);
        } else {
            out.push_str(&text[start..end]);
        }
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn alias_set(aliases: impl IntoIterator<Item = impl AsRef<str>>) -> BTreeSet<String> {
    aliases
        .into_iter()
        .map(|alias| alias.as_ref().trim().to_lowercase())
        .filter(|alias| !alias.is_empty())
        .collect()
}

fn domain_set(domains: impl IntoIterator<Item = impl AsRef<str>>) -> BTreeSet<String> {
    domains
        .into_iter()
        .filter_map(|domain| normalize_domain_token(domain.as_ref()))
        .collect()
}

fn split_email(lower: &str) -> Option<(&str, &str)> {
    let (local, domain) = lower.split_once('@')?;
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        None
    } else {
        Some((local, domain))
    }
}

fn domain_in_set(domain: &str, domains: &BTreeSet<String>) -> bool {
    domains
        .iter()
        .any(|candidate| domain == candidate || domain.ends_with(&format!(".{candidate}")))
}

fn contains_leak_keyword(lowered: &str) -> bool {
    LEAK_KEYWORDS.iter().any(|needle| lowered.contains(needle))
}

fn contains_relay_domain(lowered: &str, relays: &BTreeSet<String>) -> bool {
    relays.iter().any(|domain| lowered.contains(domain))
}

fn push_unique(out: &mut Vec<String>, value: String) {
    if !out
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(&value))
    {
        out.push(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relay_filter() -> TransportAddressFilter {
        TransportAddressFilter::new(
            Vec::<String>::new(),
            Vec::<[u8; 32]>::new(),
            ["mybot@simplelogin.co"],
        )
    }

    #[test]
    fn longer_local_part_is_not_masked_as_the_whitelisted_suffix() {
        let filter = relay_filter();
        for leak in [
            "x!mybot@simplelogin.co",
            "x#mybot@simplelogin.co",
            "not-mybot@simplelogin.co",
        ] {
            assert_eq!(
                extract_emails(leak),
                vec![leak.to_string()],
                "extractor kept a suffix of {leak}"
            );
            assert!(filter.is_transport_address(leak));
            assert!(filter.scrub_text(leak).is_none(), "kept {leak}");
            assert!(filter.leaks_in_text(&format!("see {leak} today")));
        }
        assert_eq!(
            filter
                .scrub_text("Mail to mybot@simplelogin.co.")
                .as_deref(),
            Some("Mail to mybot@simplelogin.co.")
        );
        assert_eq!(
            filter.scrub_text("Mail to mybot@simplelogin.co").as_deref(),
            Some("Mail to mybot@simplelogin.co")
        );
    }

    #[test]
    fn sentence_punctuation_keeps_a_whitelisted_alias() {
        let filter = relay_filter();
        for text in [
            "Mail to mybot@simplelogin.co!",
            "Mail to mybot@simplelogin.co?",
            "Mail to mybot@simplelogin.co,",
            "(mybot@simplelogin.co)",
        ] {
            assert_eq!(filter.scrub_text(text).as_deref(), Some(text), "{text}");
            assert!(!filter.leaks_in_text(text), "{text}");
        }
    }

    #[test]
    fn punycode_transport_domain_is_classified_whole() {
        let addr = "hop@relay.xn--p1ai";
        assert_eq!(extract_emails(addr), vec![addr.to_string()]);
        assert_eq!(
            extract_emails(&format!("see {addr} today")),
            vec![addr.to_string()]
        );
        let by_domain = TransportAddressFilter::new(
            ["relay.xn--p1ai"],
            Vec::<[u8; 32]>::new(),
            Vec::<String>::new(),
        );
        let by_digest = TransportAddressFilter::new(
            Vec::<String>::new(),
            [address_digest(addr)],
            Vec::<String>::new(),
        );
        for filter in [&by_domain, &by_digest] {
            assert!(filter.is_transport_address(addr));
            assert!(filter.scrub_text(&format!("see {addr} today")).is_none());
            let payload = serde_json::json!({ "subject": format!("see {addr} today") });
            assert!(crate::assert_agent_payload(&payload, filter).is_err());
        }
    }
}
