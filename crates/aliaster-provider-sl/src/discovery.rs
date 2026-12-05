//! Read-only SimpleLogin discovery.
//!
//! The document lists public domains, alias addresses, and forwarding
//! mailboxes. It never includes signed suffixes, vendor ids, API keys, or
//! reverse aliases. Vendor 401 and 429 responses become the stable warnings
//! `unauthorized` and `rate_limited`.

use crate::client::{page_is_short, SimpleLoginHttp};
use crate::session::{hostname, normalize_email};
use serde_json::{json, Value};

const MAX_PAGES: i64 = 200;

const WARNING_UNAUTHORIZED: &str = "unauthorized";
const WARNING_RATE_LIMITED: &str = "rate_limited";
const WARNING_PAGINATION_INCOMPLETE: &str = "pagination_incomplete";
const WARNING_MALFORMED_PAGINATION: &str = "malformed_pagination";
const WARNING_PAGINATION_TRUNCATED: &str = "pagination_truncated";
const WARNING_ALIAS_DETAIL_INCOMPLETE: &str = "alias_detail_incomplete";
const WARNING_NETWORK: &str = "network_error";
const WARNING_NO_USABLE_DESTINATIONS: &str = "no_usable_destinations";

const FORBIDDEN_KEYS: &[&str] = &[
    "id",
    "alias_id",
    "mailbox_id",
    "mailbox_ids",
    "contact_id",
    "signed_suffix",
    "suffixes",
    "reverse_alias",
    "reverse_alias_address",
    "api_key",
    "token",
    "access_token",
    "refresh_token",
    "client_secret",
    "password",
    "secret",
    "credentials",
    "authorization",
    "authentication",
];

/// Operator-facing discovery result. Safe to serialize: the builder refuses
/// forbidden keys before this value is returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryDocument {
    pub version: u32,
    pub provider: String,
    pub capabilities: Vec<String>,
    pub domains: Vec<Value>,
    pub aliases: Vec<Value>,
    pub destinations: Vec<Value>,
    pub complete: bool,
    pub warnings: Vec<String>,
    pub setup_blocked: bool,
    pub setup_block_code: Option<String>,
    pub message: Option<String>,
    pub next_action: Option<String>,
    pub free_text_destination: bool,
    pub usable_destination_count: usize,
}

impl DiscoveryDocument {
    pub fn to_value(&self) -> Value {
        json!({
            "version": self.version,
            "provider": self.provider,
            "capabilities": self.capabilities,
            "domains": self.domains,
            "aliases": self.aliases,
            "destinations": self.destinations,
            "complete": self.complete,
            "warnings": self.warnings,
            "setup_blocked": self.setup_blocked,
            "setup_block_code": self.setup_block_code,
            "message": self.message,
            "next_action": self.next_action,
            "free_text_destination": self.free_text_destination,
            "usable_destination_count": self.usable_destination_count,
        })
    }
}

pub(crate) async fn discover(http: &SimpleLoginHttp) -> DiscoveryDocument {
    let mut warnings = Vec::new();
    let mut complete = true;
    let mut domains = Vec::new();
    let mut destinations = Vec::new();
    let mut aliases = Vec::new();

    let options = match http.alias_options().await {
        Ok(options) => options,
        Err(error) => {
            return failed(status_warning(error.status));
        }
    };

    if let Some(suffixes) = options.get("suffixes").and_then(Value::as_array) {
        for item in suffixes {
            let host = ["suffix", "hostname"]
                .iter()
                .find_map(|key| item.get(*key).and_then(Value::as_str).and_then(hostname));
            if let Some(host) = host {
                domains.push(domain_value(&host));
            }
        }
    }

    if let Some(rows) = options.get("mailboxes").and_then(Value::as_array) {
        push_destinations(&mut destinations, rows);
    }
    match http.mailboxes().await {
        Ok((listed, malformed)) => {
            if malformed {
                complete = false;
                push_warning(&mut warnings, WARNING_MALFORMED_PAGINATION);
            }
            push_destinations(&mut destinations, &listed);
        }
        Err(error) => {
            if error.status == Some(404) {
                // Older accounts omit the mailbox list. Options may still have one.
            } else if matches!(error.status, Some(401 | 403 | 429)) {
                complete = false;
                push_warning(&mut warnings, status_warning(error.status));
            } else if destinations.is_empty() {
                complete = false;
                push_warning(
                    &mut warnings,
                    if error.status.is_none() {
                        WARNING_NETWORK
                    } else {
                        WARNING_PAGINATION_INCOMPLETE
                    },
                );
            }
        }
    }

    let mut page = 0i64;
    let mut seen = 0i64;
    loop {
        if seen >= MAX_PAGES {
            complete = false;
            push_warning(&mut warnings, WARNING_PAGINATION_TRUNCATED);
            break;
        }
        let payload = match http
            .get("/api/v2/aliases", &[("page_id", page.to_string())])
            .await
        {
            Ok(payload) => payload,
            Err(error) => {
                complete = false;
                push_warning(&mut warnings, status_warning(error.status));
                break;
            }
        };
        let (items, malformed) = alias_page(&payload);
        if malformed {
            complete = false;
            push_warning(&mut warnings, WARNING_MALFORMED_PAGINATION);
            break;
        }
        if items.is_empty() {
            break;
        }
        let short = page_is_short(items.len());
        for listed in items {
            let Some(address) = listed
                .get("email")
                .and_then(Value::as_str)
                .and_then(normalize_email)
            else {
                continue;
            };
            if let Some(domain) = hostname(&address) {
                domains.push(domain_value(&domain));
            }
            let mut enabled = listed.get("enabled").and_then(Value::as_bool) == Some(true);
            let Some(alias_id) = listed.get("id").and_then(Value::as_i64) else {
                complete = false;
                push_warning(&mut warnings, WARNING_ALIAS_DETAIL_INCOMPLETE);
                aliases.push(alias_value(&address, enabled, Vec::new()));
                continue;
            };
            let detail = match http.get_alias(alias_id).await {
                Ok(detail) => detail,
                Err(_) => {
                    complete = false;
                    push_warning(&mut warnings, WARNING_ALIAS_DETAIL_INCOMPLETE);
                    aliases.push(alias_value(&address, enabled, Vec::new()));
                    continue;
                }
            };
            if detail.get("enabled").and_then(Value::as_bool) == Some(false) {
                enabled = false;
            } else if detail.get("enabled").and_then(Value::as_bool) == Some(true) {
                enabled = true;
            }
            let mut dest_emails = Vec::new();
            for mailbox in mailbox_dicts(&detail) {
                if let Some(email) = mailbox
                    .get("email")
                    .and_then(Value::as_str)
                    .and_then(normalize_email)
                {
                    if !dest_emails.iter().any(|seen| seen == &email) {
                        dest_emails.push(email);
                    }
                }
            }
            aliases.push(alias_value(&address, enabled, dest_emails));
        }
        seen += 1;
        if short {
            break;
        }
        page += 1;
    }

    finalize(
        "simplelogin",
        dedupe_domains(domains),
        aliases,
        dedupe_destinations(destinations),
        complete,
        warnings,
    )
}

fn failed(warning: &str) -> DiscoveryDocument {
    finalize(
        "simplelogin",
        Vec::new(),
        Vec::new(),
        Vec::new(),
        false,
        vec![warning.to_string()],
    )
}

fn status_warning(status: Option<u16>) -> &'static str {
    match status {
        Some(401 | 403) => WARNING_UNAUTHORIZED,
        Some(429) => WARNING_RATE_LIMITED,
        None => WARNING_NETWORK,
        Some(_) => WARNING_PAGINATION_INCOMPLETE,
    }
}

fn alias_page(payload: &Value) -> (Vec<Value>, bool) {
    let Some(aliases) = payload.get("aliases").and_then(Value::as_array) else {
        return (Vec::new(), true);
    };
    let items: Vec<Value> = aliases
        .iter()
        .filter(|item| item.is_object())
        .cloned()
        .collect();
    let malformed = items.len() != aliases.len();
    (items, malformed)
}

fn push_destinations(destinations: &mut Vec<Value>, rows: &[Value]) {
    for item in rows {
        let Some(email) = item
            .get("email")
            .and_then(Value::as_str)
            .and_then(normalize_email)
        else {
            continue;
        };
        let (usable, reason) = destination_usable(item, &email);
        destinations.push(json!({
            "address": email,
            "usable": usable,
            "bound_aliases": [],
            "unavailable_reason": if usable { Value::Null } else { Value::String(reason.unwrap_or(WARNING_PAGINATION_INCOMPLETE).to_string()) },
        }));
    }
}

fn destination_usable(item: &Value, _email: &str) -> (bool, Option<&'static str>) {
    if item.get("verified").and_then(Value::as_bool) == Some(false) {
        return (false, Some("unverified"));
    }
    if item.get("disabled").and_then(Value::as_bool) == Some(true)
        || item.get("active").and_then(Value::as_bool) == Some(false)
    {
        return (false, Some("disabled"));
    }
    if item.get("verified").and_then(Value::as_bool) == Some(true) || item.get("verified").is_none()
    {
        return (true, None);
    }
    (false, Some("unverified"))
}

fn mailbox_dicts(alias: &Value) -> Vec<Value> {
    if let Some(items) = alias.get("mailboxes").and_then(Value::as_array) {
        return items
            .iter()
            .filter(|item| item.is_object())
            .cloned()
            .collect();
    }
    alias
        .get("mailbox")
        .filter(|item| item.is_object())
        .cloned()
        .into_iter()
        .collect()
}

fn domain_value(domain: &str) -> Value {
    json!({
        "domain": domain,
        "usable": true,
        "unavailable_reason": Value::Null,
    })
}

fn alias_value(address: &str, enabled: bool, destinations: Vec<String>) -> Value {
    json!({
        "address": address,
        "enabled": enabled,
        "destination_addresses": destinations,
    })
}

fn dedupe_domains(items: Vec<Value>) -> Vec<Value> {
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for item in items {
        let Some(domain) = item.get("domain").and_then(Value::as_str) else {
            continue;
        };
        if seen.iter().any(|existing: &String| existing == domain) {
            continue;
        }
        seen.push(domain.to_string());
        out.push(item);
    }
    out
}

fn dedupe_destinations(items: Vec<Value>) -> Vec<Value> {
    let mut by_address: Vec<(String, Value)> = Vec::new();
    for item in items {
        let Some(address) = item
            .get("address")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            continue;
        };
        if let Some((_, existing)) = by_address.iter_mut().find(|(key, _)| key == &address) {
            let usable = existing
                .get("usable")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || item.get("usable").and_then(Value::as_bool).unwrap_or(false);
            if let Some(object) = existing.as_object_mut() {
                object.insert("usable".to_string(), Value::Bool(usable));
                if usable {
                    object.insert("unavailable_reason".to_string(), Value::Null);
                }
            }
        } else {
            by_address.push((address, item));
        }
    }
    by_address.into_iter().map(|(_, value)| value).collect()
}

fn push_warning(warnings: &mut Vec<String>, warning: &str) {
    if !warnings.iter().any(|existing| existing == warning) {
        warnings.push(warning.to_string());
    }
}

fn finalize(
    provider: &str,
    domains: Vec<Value>,
    aliases: Vec<Value>,
    destinations: Vec<Value>,
    complete: bool,
    mut warnings: Vec<String>,
) -> DiscoveryDocument {
    let usable = destinations
        .iter()
        .filter(|item| item.get("usable").and_then(Value::as_bool) == Some(true))
        .count();
    let auth_fail = warnings
        .iter()
        .any(|warning| warning == WARNING_UNAUTHORIZED || warning == WARNING_RATE_LIMITED);
    let setup_blocked = usable == 0 && complete && !auth_fail;
    if setup_blocked {
        push_warning(&mut warnings, WARNING_NO_USABLE_DESTINATIONS);
    }
    let message = if setup_blocked {
        Some(
            "No usable SimpleLogin mailbox is configured. Add and verify a forwarding mailbox in SimpleLogin, then re-run discovery. Free-text email entry is not available."
                .to_string(),
        )
    } else {
        None
    };
    let document = DiscoveryDocument {
        version: 1,
        provider: provider.to_string(),
        capabilities: simplelogin_capabilities(),
        domains,
        aliases,
        destinations,
        complete,
        warnings,
        setup_blocked,
        setup_block_code: if setup_blocked {
            Some(WARNING_NO_USABLE_DESTINATIONS.to_string())
        } else {
            None
        },
        message,
        next_action: if setup_blocked {
            Some("rediscover".to_string())
        } else {
            None
        },
        free_text_destination: false,
        usable_destination_count: usable,
    };
    if public_document(&document.to_value()) {
        document
    } else {
        // Fail closed: a programming error must not ship a document that
        // names a signed suffix, vendor id, or reverse alias.
        DiscoveryDocument {
            version: 1,
            provider: provider.to_string(),
            capabilities: simplelogin_capabilities(),
            domains: Vec::new(),
            aliases: Vec::new(),
            destinations: Vec::new(),
            complete: false,
            warnings: vec![WARNING_PAGINATION_INCOMPLETE.to_string()],
            setup_blocked: false,
            setup_block_code: None,
            message: None,
            next_action: None,
            free_text_destination: false,
            usable_destination_count: 0,
        }
    }
}

fn simplelogin_capabilities() -> Vec<String> {
    let mut names = vec![
        "CONTACT_ISOLATION",
        "CORRESPONDENT_ADDRESS",
        "CREATE_ALIAS",
        "CUSTOM_DOMAIN",
        "DISABLE_ALIAS",
        "FORWARD_INBOUND",
        "INITIATE_AS_ALIAS",
        "REPLY_AS_ALIAS",
    ];
    names.sort_unstable();
    names.into_iter().map(str::to_string).collect()
}

fn public_document(value: &Value) -> bool {
    let mut found = Vec::new();
    walk_keys(value, &mut found);
    found.is_empty()
}

fn walk_keys(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                if FORBIDDEN_KEYS.contains(&key.as_str()) {
                    found.push(key.clone());
                }
                walk_keys(item, found);
            }
        }
        Value::Array(items) => {
            for item in items {
                walk_keys(item, found);
            }
        }
        _ => {}
    }
}
