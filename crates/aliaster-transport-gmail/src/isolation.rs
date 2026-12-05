//! Header addr-spec read isolation.
//!
//! Display names and comments are not addresses. `identity_can_see` compares
//! the identity's public alias to real addr-specs, or to a provider thread id
//! the identity already owns. `search` filters one message at a time.
//! `get_thread` authorizes the whole thread when any message is in scope, then
//! returns every message in that thread, including a follow-up whose own
//! headers do not repeat the alias.

use aliaster_core::{RawMessageView, TransportAddressFilter};
use std::collections::BTreeSet;

/// Headers used for scope and for the visible projection.
#[derive(Debug, Clone, Default)]
pub struct MailHeaders {
    pub from: Vec<String>,
    pub sender: Vec<String>,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub subject: Option<String>,
    pub snippet: Option<String>,
    pub labels: Vec<String>,
}

/// True addr-specs from From, Sender, To, and Cc. A display name such as
/// `"victim@alias.com" <attacker@evil.com>` contributes only `attacker@evil.com`.
pub fn scope_addresses(headers: &MailHeaders) -> Vec<String> {
    let mut ordered = Vec::new();
    let mut seen = BTreeSet::new();
    for value in headers
        .from
        .iter()
        .chain(headers.sender.iter())
        .chain(headers.to.iter())
        .chain(headers.cc.iter())
    {
        for spec in addr_specs(value) {
            let key = spec.to_ascii_lowercase();
            if seen.insert(key) {
                ordered.push(spec);
            }
        }
    }
    ordered
}

/// Message-level check used by search. Known provider thread ids also match,
/// which is how a later message on an already-owned thread stays visible.
pub fn identity_can_see(
    scope: &[String],
    thread_id: &str,
    alias: &str,
    known_thread_ids: &BTreeSet<String>,
) -> bool {
    let alias_key = alias.trim().to_ascii_lowercase();
    if !alias_key.is_empty()
        && scope
            .iter()
            .any(|addr| addr.trim().eq_ignore_ascii_case(&alias_key))
    {
        return true;
    }
    let thread_id = thread_id.trim();
    !thread_id.is_empty() && known_thread_ids.contains(thread_id)
}

/// Thread-level check used by get_thread. One in-scope message authorizes the
/// whole thread, so a follow-up that does not repeat the alias is still returned.
pub fn thread_in_scope(
    thread_id: &str,
    messages: &[RawMessageView],
    alias: &str,
    known_thread_ids: &BTreeSet<String>,
) -> bool {
    let thread_id = thread_id.trim();
    if !thread_id.is_empty() && known_thread_ids.contains(thread_id) {
        return true;
    }
    messages.iter().any(|message| {
        identity_can_see(&message.scope_addresses, thread_id, alias, known_thread_ids)
    })
}

/// Search keeps only the messages that pass [`identity_can_see`].
pub fn filter_search(
    messages: &[RawMessageView],
    alias: &str,
    known_thread_ids: &BTreeSet<String>,
) -> Vec<RawMessageView> {
    messages
        .iter()
        .filter(|message| {
            identity_can_see(
                &message.scope_addresses,
                &message.provider_thread_id,
                alias,
                known_thread_ids,
            )
        })
        .cloned()
        .collect()
}

/// Project one Gmail message. `scope_addresses` on the result keeps the
/// addr-specs needed for isolation and omits transport addresses so a Debug
/// print cannot reveal a reverse alias. Visible subject, snippet, participants,
/// and labels go through the three-layer filter.
pub fn project_message(
    provider_message_id: &str,
    provider_thread_id: &str,
    headers: &MailHeaders,
    filter: &TransportAddressFilter,
    bound_recipient: Option<&str>,
) -> (Vec<String>, RawMessageView) {
    let full_scope = scope_addresses(headers);
    let scope_addresses = full_scope
        .iter()
        .filter(|addr| !filter.is_transport_address(addr))
        .cloned()
        .collect::<Vec<_>>();
    let raw_participants = filter.scrub_participants(&scope_addresses, bound_recipient);
    let subject = headers
        .subject
        .as_deref()
        .and_then(|text| filter.scrub_text(text));
    let snippet = headers
        .snippet
        .as_deref()
        .and_then(|text| filter.scrub_text(text))
        .map(|text| truncate_chars(&text, 160));
    let labels = filter.scrub_labels(&headers.labels);
    let view = RawMessageView {
        provider_message_id: provider_message_id.to_string(),
        provider_thread_id: provider_thread_id.to_string(),
        subject,
        snippet,
        raw_participants,
        scope_addresses,
        labels,
    };
    (full_scope, view)
}

/// Agent-visible fields only. Provider ids and scope addresses stay off this value.
pub fn agent_message_fields(view: &RawMessageView) -> serde_json::Value {
    serde_json::json!({
        "subject": view.subject,
        "snippet": view.snippet,
        "participants": view.raw_participants,
        "labels": view.labels,
    })
}

pub fn agent_thread_fields(
    subject: &Option<String>,
    snippet: &Option<String>,
    participants: &[String],
    labels: &[String],
    messages: &[RawMessageView],
) -> serde_json::Value {
    serde_json::json!({
        "subject": subject,
        "snippet": snippet,
        "participants": participants,
        "labels": labels,
        "messages": messages.iter().map(agent_message_fields).collect::<Vec<_>>(),
    })
}

fn truncate_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn addr_specs(value: &str) -> Vec<String> {
    split_addresses(&strip_controls(value))
        .into_iter()
        .filter_map(|part| mailbox_addr_spec(&part))
        .collect()
}

fn strip_controls(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            let code = ch as u32;
            if code < 32 || code == 127 {
                ' '
            } else {
                ch
            }
        })
        .collect()
}

fn split_addresses(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut angle = 0i32;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' && in_quotes {
            current.push(ch);
            if let Some(next) = chars.next() {
                current.push(next);
            }
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            current.push(ch);
            continue;
        }
        if !in_quotes && ch == '<' {
            angle += 1;
            current.push(ch);
            continue;
        }
        if !in_quotes && ch == '>' && angle > 0 {
            angle -= 1;
            current.push(ch);
            continue;
        }
        if ch == ',' && !in_quotes && angle == 0 {
            let trimmed = current.trim();
            if !trimmed.is_empty() {
                parts.push(trimmed.to_string());
            }
            current.clear();
            continue;
        }
        current.push(ch);
    }
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        parts.push(trimmed.to_string());
    }
    parts
}

fn mailbox_addr_spec(input: &str) -> Option<String> {
    let without_comments = strip_comments(input);
    if without_comments.contains('<') {
        let inside = angle_contents(&without_comments)?;
        return plain_addr_spec(inside.trim());
    }
    let trimmed = without_comments.trim();
    if let Some(unquoted) = unquote(trimmed) {
        if let Some(spec) = plain_addr_spec(unquoted.trim()) {
            return Some(spec);
        }
    }
    let specs: Vec<String> = trimmed
        .split_whitespace()
        .filter_map(|token| plain_addr_spec(token.trim_matches(|ch| ch == '"' || ch == ',')))
        .collect();
    if specs.len() == 1 {
        specs.into_iter().next()
    } else {
        None
    }
}

fn angle_contents(text: &str) -> Option<&str> {
    let start = text.rfind('<')?;
    let rest = &text[start + 1..];
    let end = rest.find('>')?;
    Some(&rest[..end])
}

fn unquote(text: &str) -> Option<&str> {
    let text = text.trim();
    if text.len() >= 2 && text.starts_with('"') && text.ends_with('"') {
        Some(&text[1..text.len() - 1])
    } else {
        None
    }
}

fn strip_comments(input: &str) -> String {
    let mut out = String::new();
    let mut depth = 0i32;
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' && in_quotes {
            out.push(ch);
            if let Some(next) = chars.next() {
                out.push(next);
            }
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            out.push(ch);
            continue;
        }
        if !in_quotes && ch == '(' {
            depth += 1;
            continue;
        }
        if !in_quotes && ch == ')' && depth > 0 {
            depth -= 1;
            continue;
        }
        if depth == 0 {
            out.push(ch);
        }
    }
    out
}

fn plain_addr_spec(text: &str) -> Option<String> {
    let text = text.trim();
    if text.len() >= 2 && text.starts_with('<') && text.ends_with('>') {
        return plain_addr_spec(&text[1..text.len() - 1]);
    }
    if text.matches('@').count() != 1 {
        return None;
    }
    let (local, domain) = text.split_once('@')?;
    if local.is_empty() || domain.is_empty() {
        return None;
    }
    if text
        .chars()
        .any(|ch| ch.is_whitespace() || (ch as u32) < 32 || "<>\"(),;:\\[]".contains(ch))
    {
        return None;
    }
    Some(text.to_string())
}
