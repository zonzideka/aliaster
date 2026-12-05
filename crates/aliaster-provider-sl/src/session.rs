//! Audited SimpleLogin session facade.
//!
//! Writes check `ALIASTER_READONLY` and `ALIASTER_DOMAIN_ALLOWLIST` before
//! any HTTP request, then append a 0600 JSONL audit record. The record
//! stores the action, the public alias, the external contact, and a status
//! code. It does not store the API key or a reverse alias.

use crate::audit::AuditLog;
use crate::client::{page_is_short, HttpError, SimpleLoginHttp};
use crate::config::{validate_base_url, SessionSettings};
use crate::discovery::{self, DiscoveryDocument};
use aliaster_core::{
    AliasterError, DomainPolicy, ErrorCode, HiddenTransportAddress, SecretKey, SecretSource,
};
use serde_json::{json, Value};
use zeroize::Zeroizing;

const MAX_PAGES: i64 = 200;

/// Result of creating or reusing a SimpleLogin contact.
///
/// `transport_address` is the reverse-alias hop. Debug and Display redact it.
#[derive(Clone)]
pub struct ContactBinding {
    pub alias_email: String,
    pub contact: String,
    pub transport_address: HiddenTransportAddress,
    pub existed: bool,
    pub provider_contact_id: Option<String>,
}

/// Result of creating or reusing a custom alias.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedAlias {
    pub email: String,
    pub provider_alias_id: Option<String>,
    pub existed: bool,
}

/// Result of an idempotent alias enable or disable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToggleResult {
    pub email: String,
    pub enabled: bool,
    pub changed: bool,
}

/// Policy, audit, and HTTP session. This is the only SimpleLogin write API.
pub struct SlctlSession {
    http: SimpleLoginHttp,
    policy: DomainPolicy,
    audit: AuditLog,
}

impl SlctlSession {
    /// Load the API key from `secrets` and open a session.
    pub fn connect(
        secrets: &dyn SecretSource,
        settings: SessionSettings,
    ) -> Result<Self, AliasterError> {
        let key_bytes = secrets.resolve_secret(SecretKey::SimpleLoginApiKey)?;
        let key = String::from_utf8(key_bytes.to_vec()).map_err(|_| {
            AliasterError::new(
                ErrorCode::IdentityConfigError,
                "SIMPLELOGIN_API_KEY is invalid",
            )
        })?;
        let key = key.trim().to_string();
        if key.is_empty() {
            return Err(AliasterError::new(
                ErrorCode::IdentityConfigError,
                "SIMPLELOGIN_API_KEY is required",
            ));
        }
        let base = validate_base_url(&settings.base_url)?;
        let (allowlist, readonly) = if settings.discovery {
            (Vec::new(), true)
        } else {
            (settings.domain_allowlist.clone(), settings.readonly)
        };
        let http = SimpleLoginHttp::new(base, Zeroizing::new(key.clone()))?;
        let audit = AuditLog::new(settings.audit_log_path, &key);
        Ok(Self {
            http,
            policy: DomainPolicy::new(allowlist, readonly),
            audit,
        })
    }

    pub async fn user_info(&self) -> Result<Value, AliasterError> {
        let result = self.http.get("/api/user_info", &[]).await;
        self.finish("whoami", None, None, result)
    }

    pub async fn list_aliases(&self) -> Result<Vec<Value>, AliasterError> {
        let result = self.collect_aliases().await;
        let result = result.map(|aliases| {
            aliases
                .into_iter()
                .filter(|alias| {
                    json_str(alias.get("email")).is_some_and(|email| self.policy.is_allowed(&email))
                })
                .collect()
        });
        self.finish("alias.list", None, None, result)
    }

    pub async fn create_contact(
        &self,
        identifier: &str,
        contact: &str,
    ) -> Result<ContactBinding, AliasterError> {
        let alias_label = identifier.to_string();
        let contact_label = contact.to_string();
        if let Err(error) = self.policy.assert_writable("contact.create") {
            self.audit_status(
                "contact.create",
                Some(&alias_label),
                Some(&contact_label),
                "denied",
            );
            return Err(error);
        }
        let result = self.create_contact_inner(identifier, contact).await;
        self.finish(
            "contact.create",
            Some(&alias_label),
            Some(&contact_label),
            result,
        )
    }

    pub async fn create_alias(
        &self,
        email: &str,
        note: Option<&str>,
        mailbox_email: Option<&str>,
    ) -> Result<CreatedAlias, AliasterError> {
        if let Err(error) = self.policy.assert_writable("alias.create") {
            self.audit_status("alias.create", Some(email), None, "denied");
            return Err(error);
        }
        let result = self.create_alias_inner(email, note, mailbox_email).await;
        self.finish("alias.create", Some(email), None, result)
    }

    pub async fn set_alias_enabled(
        &self,
        identifier: &str,
        enabled: bool,
    ) -> Result<ToggleResult, AliasterError> {
        if let Err(error) = self.policy.assert_writable("alias.toggle") {
            self.audit_status("alias.toggle", Some(identifier), None, "denied");
            return Err(error);
        }
        let result = self.toggle_inner(identifier, enabled).await;
        self.finish("alias.toggle", Some(identifier), None, result)
    }

    pub async fn discover(&self) -> Result<DiscoveryDocument, AliasterError> {
        let document = discovery::discover(&self.http).await;
        self.finish("discover", None, None, Ok(document))
    }

    async fn create_contact_inner(
        &self,
        identifier: &str,
        contact: &str,
    ) -> Result<ContactBinding, HttpError> {
        let alias = self.resolve_alias(identifier).await?;
        let alias_id =
            json_i64(alias.get("id")).ok_or_else(|| provider_http(None, "alias id is missing"))?;
        let alias_email = json_str(alias.get("email")).unwrap_or_default();
        let wanted = normalize_email(contact)
            .ok_or_else(|| provider_http(None, "correspondent address is invalid"))?;
        let existing = self.collect_contacts(alias_id).await?;
        if let Some(found) = find_contact(&existing, &wanted) {
            if let Some(binding) = contact_binding(&found, &alias_email, true) {
                return Ok(binding);
            }
        }
        let created = self.http.create_contact(alias_id, contact).await?;
        let existed = created
            .get("existed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        contact_binding(&created, &alias_email, existed).ok_or_else(|| {
            provider_http(None, "contact response did not include a transport address")
        })
    }

    async fn create_alias_inner(
        &self,
        email: &str,
        note: Option<&str>,
        mailbox_email: Option<&str>,
    ) -> Result<CreatedAlias, HttpError> {
        self.policy
            .assert_alias_allowed(email)
            .map_err(policy_http)?;
        let (local, domain) = email.split_once('@').ok_or_else(|| {
            policy_http(AliasterError::new(
                ErrorCode::PolicyDenied,
                "not an email address",
            ))
        })?;
        let listed = self.collect_aliases().await?;
        let matches: Vec<Value> = listed
            .into_iter()
            .filter(|item| {
                json_str(item.get("email")).is_some_and(|found| found.eq_ignore_ascii_case(email))
            })
            .collect();
        if !matches.is_empty() {
            if matches.len() != 1 {
                return Err(policy_http(AliasterError::new(
                    ErrorCode::PolicyDenied,
                    "existing alias match is ambiguous",
                )));
            }
            return self.reuse_alias(&matches[0], mailbox_email).await;
        }
        let options = self.http.alias_options().await?;
        let signed = signed_suffix_for_domain(&options, domain).ok_or_else(|| {
            policy_http(AliasterError::new(
                ErrorCode::PolicyDenied,
                "alias domain is not available for custom alias creation",
            ))
        })?;
        let mailbox_id = self.mailbox_id_for_create(&options, mailbox_email).await?;
        let mut body = json!({
            "alias_prefix": local,
            "signed_suffix": signed,
            "mailbox_ids": [mailbox_id],
        });
        if let Some(note) = note.filter(|note| !note.is_empty()) {
            body["note"] = Value::String(note.to_string());
        }
        let created = self.http.create_custom_alias(&body).await?;
        Ok(CreatedAlias {
            email: json_str(created.get("email")).unwrap_or_else(|| email.to_string()),
            provider_alias_id: created.get("id").and_then(id_string),
            existed: false,
        })
    }

    async fn toggle_inner(
        &self,
        identifier: &str,
        enabled: bool,
    ) -> Result<ToggleResult, HttpError> {
        let alias = self.resolve_alias(identifier).await?;
        let before = alias
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let email = json_str(alias.get("email")).unwrap_or_else(|| identifier.to_string());
        if before == enabled {
            return Ok(ToggleResult {
                email,
                enabled: before,
                changed: false,
            });
        }
        let alias_id =
            json_i64(alias.get("id")).ok_or_else(|| provider_http(None, "alias id is missing"))?;
        let raw = self.http.toggle_alias(alias_id).await?;
        let after = raw
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(!before);
        Ok(ToggleResult {
            email,
            enabled: after,
            changed: true,
        })
    }

    async fn reuse_alias(
        &self,
        listed: &Value,
        mailbox_email: Option<&str>,
    ) -> Result<CreatedAlias, HttpError> {
        if listed.get("enabled").and_then(Value::as_bool) != Some(true) {
            return Err(policy_http(AliasterError::new(
                ErrorCode::PolicyDenied,
                "existing alias is disabled; refuse to activate a disabled vendor alias",
            )));
        }
        let alias_id = json_i64(listed.get("id")).ok_or_else(|| {
            policy_http(AliasterError::new(
                ErrorCode::PolicyDenied,
                "existing alias detail is missing",
            ))
        })?;
        let detail = self.http.get_alias(alias_id).await.map_err(|_| {
            policy_http(AliasterError::new(
                ErrorCode::PolicyDenied,
                "existing alias detail is missing",
            ))
        })?;
        require_mailbox_match(&detail, mailbox_email)?;
        Ok(CreatedAlias {
            email: json_str(detail.get("email"))
                .or_else(|| json_str(listed.get("email")))
                .unwrap_or_default(),
            provider_alias_id: detail.get("id").and_then(id_string),
            existed: true,
        })
    }

    async fn mailbox_id_for_create(
        &self,
        options: &Value,
        mailbox_email: Option<&str>,
    ) -> Result<i64, HttpError> {
        let raw = options.get("mailboxes");
        let empty = raw.and_then(Value::as_array).is_some_and(Vec::is_empty);
        let mailboxes = if raw.is_none() || empty {
            let (listed, malformed) =
                self.http.mailboxes().await.map_err(|_| {
                    provider_http(Some(400), "no mailbox available for alias creation")
                })?;
            if malformed {
                return Err(policy_http(AliasterError::new(
                    ErrorCode::PolicyDenied,
                    "mailbox listing is malformed",
                )));
            }
            listed
        } else if let Some(items) = raw.and_then(Value::as_array) {
            items.clone()
        } else {
            return Err(policy_http(AliasterError::new(
                ErrorCode::PolicyDenied,
                "mailbox listing is malformed",
            )));
        };
        mailbox_id(&mailboxes, mailbox_email)
    }

    async fn resolve_alias(&self, identifier: &str) -> Result<Value, HttpError> {
        let ident = identifier.trim();
        if ident.is_empty() {
            return Err(not_found("alias identifier is empty"));
        }
        if ident.chars().all(|ch| ch.is_ascii_digit()) {
            let alias_id = ident
                .parse::<i64>()
                .map_err(|_| not_found("alias not found"))?;
            let alias = self.http.get_alias(alias_id).await?;
            let email = json_str(alias.get("email")).unwrap_or_default();
            self.policy
                .assert_alias_allowed(&email)
                .map_err(policy_http)?;
            return Ok(alias);
        }
        if !ident.contains('@') {
            return Err(not_found("expected alias email or numeric id"));
        }
        self.policy
            .assert_alias_allowed(ident)
            .map_err(policy_http)?;
        let aliases = self.collect_aliases().await?;
        for alias in aliases {
            let email = json_str(alias.get("email")).unwrap_or_default();
            if email.eq_ignore_ascii_case(ident) {
                let alias_id =
                    json_i64(alias.get("id")).ok_or_else(|| not_found("alias not found"))?;
                let detail = self.http.get_alias(alias_id).await?;
                let detail_email = json_str(detail.get("email")).unwrap_or(email);
                self.policy
                    .assert_alias_allowed(&detail_email)
                    .map_err(policy_http)?;
                return Ok(detail);
            }
        }
        Err(not_found("alias not found"))
    }

    async fn collect_aliases(&self) -> Result<Vec<Value>, HttpError> {
        self.collect_pages(None).await
    }

    async fn collect_contacts(&self, alias_id: i64) -> Result<Vec<Value>, HttpError> {
        self.collect_pages(Some(alias_id)).await
    }

    async fn collect_pages(&self, alias_id: Option<i64>) -> Result<Vec<Value>, HttpError> {
        let mut page = 0;
        let mut all = Vec::new();
        loop {
            let items = match alias_id {
                None => self.http.aliases_page(page).await?,
                Some(alias_id) => self.http.contacts_page(alias_id, page).await?,
            };
            if items.is_empty() {
                return Ok(all);
            }
            let short = page_is_short(items.len());
            all.extend(items);
            if short {
                return Ok(all);
            }
            page += 1;
            if page >= MAX_PAGES {
                return Err(provider_http(None, "pagination truncated"));
            }
        }
    }

    fn finish<T>(
        &self,
        action: &str,
        alias: Option<&str>,
        contact: Option<&str>,
        result: Result<T, HttpError>,
    ) -> Result<T, AliasterError> {
        match result {
            Ok(value) => {
                self.audit_status(action, alias, contact, "ok");
                Ok(value)
            }
            Err(error) => {
                self.audit_status(action, alias, contact, audit_status(&error));
                Err(error.error)
            }
        }
    }

    fn audit_status(&self, action: &str, alias: Option<&str>, contact: Option<&str>, status: &str) {
        // Audit failure must not replace the vendor or policy result.
        let _ = self.audit.record(action, alias, contact, status);
    }
}

fn audit_status(error: &HttpError) -> &'static str {
    match error.status {
        None if error.error.code == ErrorCode::PolicyDenied => "denied",
        None if error.error.message.contains("network") => "error:network",
        Some(404) => "not_found",
        Some(401) => "error:401",
        Some(403) => "error:403",
        Some(429) => "error:429",
        Some(_) => "error",
        None => "error",
    }
}

fn policy_http(error: AliasterError) -> HttpError {
    HttpError {
        status: None,
        error,
    }
}

fn not_found(message: &str) -> HttpError {
    HttpError {
        status: Some(404),
        error: AliasterError::new(ErrorCode::AliasProviderError, message),
    }
}

fn provider_http(status: Option<u16>, message: &str) -> HttpError {
    HttpError {
        status,
        error: AliasterError::new(ErrorCode::AliasProviderError, message),
    }
}

fn find_contact(contacts: &[Value], wanted: &str) -> Option<Value> {
    contacts
        .iter()
        .find(|item| {
            json_str(item.get("contact"))
                .and_then(|email| normalize_email(&email))
                .is_some_and(|email| email == wanted)
        })
        .cloned()
}

fn contact_binding(value: &Value, alias_email: &str, existed: bool) -> Option<ContactBinding> {
    let transport = transport_address(value)?;
    Some(ContactBinding {
        alias_email: alias_email.to_string(),
        contact: json_str(value.get("contact")).unwrap_or_default(),
        transport_address: HiddenTransportAddress::new(transport),
        existed,
        provider_contact_id: value.get("id").and_then(id_string),
    })
}

fn transport_address(value: &Value) -> Option<String> {
    if let Some(address) = json_str(value.get("reverse_alias_address")) {
        if let Some(spec) = bare_or_angle(&address) {
            return Some(spec);
        }
    }
    json_str(value.get("reverse_alias")).and_then(|value| bare_or_angle(&value))
}

fn bare_or_angle(value: &str) -> Option<String> {
    let text = value.trim();
    if let Some(start) = text.rfind('<') {
        let end = text[start + 1..].find('>')? + start + 1;
        let spec = text[start + 1..end].trim();
        if spec.contains('@') && !spec.chars().any(char::is_whitespace) {
            return Some(spec.to_string());
        }
        return None;
    }
    if text.contains('@') && !text.chars().any(char::is_whitespace) && !text.contains('<') {
        Some(text.to_string())
    } else {
        None
    }
}

fn require_mailbox_match(alias: &Value, mailbox_email: Option<&str>) -> Result<(), HttpError> {
    let expected = mailbox_email.and_then(normalize_email).ok_or_else(|| {
        policy_http(AliasterError::new(
            ErrorCode::PolicyDenied,
            "mailbox email binding is required for alias reuse",
        ))
    })?;
    let boxes = mailbox_dicts(alias);
    if boxes.is_empty() {
        return Err(policy_http(AliasterError::new(
            ErrorCode::PolicyDenied,
            "existing alias mailboxes are missing",
        )));
    }
    let mut emails = Vec::new();
    for item in boxes {
        let email = json_str(item.get("email"))
            .and_then(|email| normalize_email(&email))
            .ok_or_else(|| {
                policy_http(AliasterError::new(
                    ErrorCode::PolicyDenied,
                    "existing alias mailboxes are missing",
                ))
            })?;
        if !emails.iter().any(|seen| seen == &email) {
            emails.push(email);
        }
    }
    if emails.len() != 1 || emails[0] != expected {
        return Err(policy_http(AliasterError::new(
            ErrorCode::PolicyDenied,
            "existing alias forwarding mailbox does not uniquely match the configured mailbox email",
        )));
    }
    Ok(())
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

/// Resolve the forwarding mailbox id by exact email match.
///
/// Never fall back to `mailboxes[0]`. Python P1-3 locked that footgun; keep the
/// Rust path equally strict.
fn mailbox_id(mailboxes: &[Value], mailbox_email: Option<&str>) -> Result<i64, HttpError> {
    if mailboxes.is_empty() {
        return Err(provider_http(
            Some(400),
            "no mailbox available for alias creation",
        ));
    }
    let expected = mailbox_email.and_then(normalize_email).ok_or_else(|| {
        policy_http(AliasterError::new(
            ErrorCode::PolicyDenied,
            "mailbox email binding is required for alias creation",
        ))
    })?;
    let mut hits = Vec::new();
    for item in mailboxes {
        if !mailbox_usable(item) {
            continue;
        }
        let Some(id) = json_i64(item.get("id")) else {
            continue;
        };
        let Some(email) = json_str(item.get("email")).and_then(|email| normalize_email(&email))
        else {
            continue;
        };
        if email == expected && !hits.contains(&id) {
            hits.push(id);
        }
    }
    if hits.len() != 1 {
        return Err(policy_http(AliasterError::new(
            ErrorCode::PolicyDenied,
            "forwarding mailbox does not uniquely match the configured mailbox email",
        )));
    }
    Ok(hits[0])
}

fn mailbox_usable(item: &Value) -> bool {
    if item.get("verified").and_then(Value::as_bool) == Some(false) {
        return false;
    }
    if item.get("disabled").and_then(Value::as_bool) == Some(true) {
        return false;
    }
    item.get("active").and_then(Value::as_bool) != Some(false)
}

/// Pick the unique signed suffix whose host equals `domain`.
///
/// Host comparison is exact. A suffix for `notexample.com` must not win when
/// the allowlisted domain is `example.com` (Python P1-2 regression).
fn signed_suffix_for_domain(options: &Value, domain: &str) -> Option<String> {
    let target = hostname(domain)?;
    let suffixes = options.get("suffixes")?.as_array()?;
    let mut matches = Vec::new();
    for item in suffixes {
        let Some(signed) = json_str(item.get("signed_suffix")).filter(|value| !value.is_empty())
        else {
            continue;
        };
        let mut hosts = Vec::new();
        if let Some(host) = json_str(item.get("suffix")).and_then(|value| hostname(&value)) {
            hosts.push(host);
        }
        if let Some(host) = json_str(item.get("hostname")).and_then(|value| hostname(&value)) {
            hosts.push(host);
        }
        if let Some(host) = hostname(&signed) {
            hosts.push(host);
        }
        if hosts.iter().any(|host| host == &target) && !matches.iter().any(|seen| seen == &signed) {
            matches.push(signed);
        }
    }
    if matches.len() == 1 {
        matches.pop()
    } else {
        None
    }
}

pub(crate) fn hostname(raw: &str) -> Option<String> {
    let mut text = raw.trim().to_ascii_lowercase();
    if text.is_empty() {
        return None;
    }
    if let Some((_, host)) = text.rsplit_once('@') {
        text = host.to_string();
    }
    let text = text.trim_matches('.').to_string();
    if text.is_empty()
        || text
            .chars()
            .any(|ch| ch.is_whitespace() || ch == '/' || ch == ':')
    {
        return None;
    }
    let labels: Vec<&str> = text.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    if labels.iter().any(|label| {
        label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
    }) {
        return None;
    }
    Some(text)
}

pub(crate) fn normalize_email(raw: &str) -> Option<String> {
    let text = raw.trim().to_ascii_lowercase();
    if text.matches('@').count() != 1 {
        return None;
    }
    let (local, host) = text.split_once('@')?;
    let host = host.trim_matches('.');
    if local.is_empty() || host.is_empty() {
        None
    } else {
        Some(format!("{local}@{host}"))
    }
}

fn json_str(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

fn json_i64(value: Option<&Value>) -> Option<i64> {
    let value = value?;
    value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|number| i64::try_from(number).ok()))
        .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
}

fn id_string(value: &Value) -> Option<String> {
    json_i64(Some(value))
        .map(|id| id.to_string())
        .or_else(|| json_str(Some(value)))
}

#[cfg(test)]
mod signed_suffix_tests {
    use super::signed_suffix_for_domain;
    use serde_json::json;

    #[test]
    fn exact_domain_wins_over_substring_neighbor() {
        let options = json!({
            "suffixes": [
                {
                    "suffix": "@notexample.com",
                    "signed_suffix": ".notexample.com.signed"
                },
                {
                    "suffix": "@example.com",
                    "signed_suffix": ".example.com.signed"
                }
            ]
        });
        assert_eq!(
            signed_suffix_for_domain(&options, "example.com").as_deref(),
            Some(".example.com.signed")
        );
        assert_eq!(
            signed_suffix_for_domain(&options, "notexample.com").as_deref(),
            Some(".notexample.com.signed")
        );
    }

    #[test]
    fn substring_only_suffix_is_not_selected() {
        let options = json!({
            "suffixes": [
                {
                    "suffix": "@notexample.com",
                    "signed_suffix": ".notexample.com.signed"
                }
            ]
        });
        assert_eq!(signed_suffix_for_domain(&options, "example.com"), None);
    }

    #[test]
    fn ambiguous_exact_matches_refuse() {
        let options = json!({
            "suffixes": [
                {
                    "suffix": "@example.com",
                    "signed_suffix": ".example.com.one"
                },
                {
                    "hostname": "example.com",
                    "signed_suffix": ".example.com.two"
                }
            ]
        });
        assert_eq!(signed_suffix_for_domain(&options, "example.com"), None);
    }
}

#[cfg(test)]
mod mailbox_id_tests {
    use super::{mailbox_id, require_mailbox_match};
    use serde_json::json;

    #[test]
    fn selects_configured_mailbox_not_index_zero() {
        let mailboxes = vec![
            json!({"id": 1, "email": "first@example.com", "verified": true}),
            json!({"id": 2, "email": "mailbox@example.com", "verified": true}),
        ];
        let got = mailbox_id(&mailboxes, Some("mailbox@example.com"));
        assert!(got.is_ok(), "expected configured mailbox id, got error");
        assert_eq!(got.ok(), Some(2));
    }

    #[test]
    fn refuses_when_only_other_mailboxes_exist() {
        let mailboxes = vec![json!({"id": 1, "email": "first@example.com", "verified": true})];
        let err = mailbox_id(&mailboxes, Some("mailbox@example.com"));
        assert!(err.is_err());
        assert!(err
            .err()
            .unwrap()
            .error
            .message
            .contains("does not uniquely match"));
    }

    #[test]
    fn refuses_missing_mailbox_email_binding() {
        let mailboxes = vec![json!({"id": 1, "email": "first@example.com", "verified": true})];
        let err = mailbox_id(&mailboxes, None);
        assert!(err.is_err());
        assert!(err
            .err()
            .unwrap()
            .error
            .message
            .contains("mailbox email binding is required"));
    }

    #[test]
    fn reuse_requires_unique_matching_mailbox() {
        let alias = json!({
            "mailboxes": [
                {"email": "first@example.com"},
                {"email": "mailbox@example.com"}
            ]
        });
        let err = require_mailbox_match(&alias, Some("mailbox@example.com"));
        assert!(err.is_err());
        assert!(err
            .err()
            .unwrap()
            .error
            .message
            .contains("does not uniquely match the configured mailbox email"));
        let ok = json!({"mailboxes": [{"email": "mailbox@example.com"}]});
        assert!(require_mailbox_match(&ok, Some("mailbox@example.com")).is_ok());
    }
}
