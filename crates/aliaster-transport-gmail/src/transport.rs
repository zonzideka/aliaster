//! `MailTransport` for Gmail REST.
//!
//! The access token comes from the OAuth seed (`SecretKey::GmailOAuthSeed`)
//! and, when configured, a refresh cache. Send addresses the reverse-alias
//! hop in `entry.transport_to` and stamps the deterministic Message-ID.
//! Reply stays on the Gmail thread and does not call SimpleLogin.

use crate::isolation::{self, MailHeaders};
use crate::mime::{self, MimeMessage};
use crate::oauth::{self, UserCredentials};
use crate::rest::{self, header_values, GmailMessage, GmailRest};
use crate::storage;
use crate::DEFAULT_API_BASE;
use aliaster_core::{
    outbound_rfc822_message_id, AliasterError, ErrorCode, HiddenTransportAddress, Identity,
    MailTransport, ProviderReceipt, RawMessageView, RawThreadView, SecretKey, SecretSource,
    TransportAddressFilter, TransportCapability,
};
use async_trait::async_trait;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Mutex;

/// Non-secret Gmail settings. API bases that are not HTTPS must be loopback.
#[derive(Debug, Clone)]
pub struct GmailSettings {
    pub api_base: String,
    pub token_endpoint: String,
    pub learned_domains: BTreeSet<String>,
    pub address_digests: BTreeSet<[u8; 32]>,
    pub extra_identity_aliases: BTreeSet<String>,
    pub known_thread_ids: BTreeSet<String>,
    pub refresh_cache_path: Option<PathBuf>,
}

impl Default for GmailSettings {
    fn default() -> Self {
        Self {
            api_base: DEFAULT_API_BASE.to_string(),
            token_endpoint: crate::DEFAULT_TOKEN_ENDPOINT.to_string(),
            learned_domains: BTreeSet::new(),
            address_digests: BTreeSet::new(),
            extra_identity_aliases: BTreeSet::new(),
            known_thread_ids: BTreeSet::new(),
            refresh_cache_path: None,
        }
    }
}

/// Live Gmail mailbox. Credentials are not part of Debug.
pub struct GmailTransport {
    rest: GmailRest,
    token_endpoint: String,
    creds: Mutex<UserCredentials>,
    seed_sha256: String,
    refresh_cache_path: Option<PathBuf>,
    observed_cache: Mutex<Option<Vec<u8>>>,
    learned_domains: BTreeSet<String>,
    address_digests: BTreeSet<[u8; 32]>,
    extra_identity_aliases: BTreeSet<String>,
    known_thread_ids: BTreeSet<String>,
}

impl GmailTransport {
    pub fn connect(
        secrets: &dyn SecretSource,
        settings: GmailSettings,
    ) -> Result<Self, AliasterError> {
        oauth::validate_http_target(&settings.api_base)?;
        oauth::validate_http_target(&settings.token_endpoint)?;
        let seed = secrets.resolve_secret(SecretKey::GmailOAuthSeed)?;
        let seed_sha256 = oauth::sha256_hex(&seed);
        let parsed = oauth::parse_credentials(&seed)?;
        let (creds, observed) = match settings.refresh_cache_path.as_deref() {
            Some(path) => match oauth::load_cached(path, &seed_sha256, &parsed)? {
                Some(snapshot) => (
                    snapshot.credentials.unwrap_or(parsed),
                    Some(snapshot.observed),
                ),
                None => (parsed, None),
            },
            None => (parsed, None),
        };
        Ok(Self {
            rest: GmailRest::new(settings.api_base)?,
            token_endpoint: settings.token_endpoint,
            creds: Mutex::new(creds),
            seed_sha256,
            refresh_cache_path: settings.refresh_cache_path,
            observed_cache: Mutex::new(observed),
            learned_domains: settings.learned_domains,
            address_digests: settings.address_digests,
            extra_identity_aliases: settings.extra_identity_aliases,
            known_thread_ids: settings.known_thread_ids,
        })
    }

    fn filter_for(&self, identity: &Identity) -> TransportAddressFilter {
        let mut aliases = self.extra_identity_aliases.clone();
        aliases.insert(identity.public_alias.trim().to_ascii_lowercase());
        TransportAddressFilter::new(
            self.learned_domains.iter().cloned(),
            self.address_digests.iter().copied(),
            aliases,
        )
    }

    async fn bearer(&self) -> Result<String, AliasterError> {
        let needs_refresh = {
            let creds = self.creds.lock().map_err(|_| lock_error())?;
            !oauth::access_token_fresh(&creds)
        };
        if needs_refresh {
            self.refresh().await?;
        }
        let creds = self.creds.lock().map_err(|_| lock_error())?;
        if creds.access_token.is_empty() {
            return Err(AliasterError::new(
                ErrorCode::IdentityConfigError,
                "Gmail OAuth refresh failed",
            ));
        }
        Ok(creds.access_token.to_string())
    }

    async fn refresh(&self) -> Result<(), AliasterError> {
        let mut updated = {
            let creds = self.creds.lock().map_err(|_| lock_error())?;
            UserCredentials {
                client_id: creds.client_id.clone(),
                client_secret: zeroize::Zeroizing::new(creds.client_secret.to_string()),
                refresh_token: zeroize::Zeroizing::new(creds.refresh_token.to_string()),
                access_token: zeroize::Zeroizing::new(creds.access_token.to_string()),
                expiry: creds.expiry,
            }
        };
        oauth::refresh_access_token(&self.token_endpoint, &mut updated).await?;
        if let Some(path) = self.refresh_cache_path.clone() {
            let observed = self
                .observed_cache
                .lock()
                .map_err(|_| lock_error())?
                .clone();
            if path.exists() {
                let current = std::fs::read(&path).unwrap_or_default();
                if observed.as_ref() != Some(&current) {
                    return Err(AliasterError::new(
                        ErrorCode::IdentityConfigError,
                        "Gmail OAuth refresh cache changed; reload the client before retrying",
                    ));
                }
            }
            let bytes = oauth::cache_bytes(&self.seed_sha256, &updated)?;
            let overwrite = path.exists();
            storage::write_private(&path, &bytes, overwrite)?;
            *self.observed_cache.lock().map_err(|_| lock_error())? = Some(bytes);
        }
        *self.creds.lock().map_err(|_| lock_error())? = updated;
        Ok(())
    }

    fn project(
        &self,
        message: &GmailMessage,
        identity: &Identity,
    ) -> (Vec<String>, RawMessageView) {
        let headers = mail_headers(message);
        isolation::project_message(
            &message.id,
            &message.thread_id,
            &headers,
            &self.filter_for(identity),
            None,
        )
    }
}

#[async_trait]
impl MailTransport for GmailTransport {
    fn driver(&self) -> &'static str {
        "gmail"
    }

    fn capabilities(&self) -> BTreeSet<TransportCapability> {
        BTreeSet::from([
            TransportCapability::ReadMessages,
            TransportCapability::SearchMessages,
            TransportCapability::SendMessage,
            TransportCapability::ReplyThread,
            TransportCapability::NativeThreadRef,
            TransportCapability::SetMessageId,
            TransportCapability::ReconcileMessageId,
        ])
    }

    async fn send(
        &self,
        entry: &aliaster_core::OutboxEntry,
    ) -> Result<ProviderReceipt, AliasterError> {
        let to = entry
            .transport_to
            .as_ref()
            .map(|address| address.expose().to_string())
            .filter(|address| address.contains('@'))
            .ok_or_else(|| {
                AliasterError::new(
                    ErrorCode::GmailAdapterError,
                    "gmail send requires a transport address",
                )
            })?;
        let message_id = if entry.outbound_message_id.trim().is_empty() {
            outbound_rfc822_message_id(&entry.request_id)?
        } else {
            entry.outbound_message_id.trim().to_string()
        };
        let raw = mime::encode_raw(&mime::render(&MimeMessage {
            to,
            subject: entry.subject.clone(),
            body: mime::sanitize_body(entry.body.as_deref().unwrap_or("")),
            message_id,
            in_reply_to: None,
            references: None,
        }));
        let token = self.bearer().await?;
        self.rest.send_raw(&token, &raw, None).await
    }

    async fn reply(
        &self,
        entry: &aliaster_core::OutboxEntry,
    ) -> Result<ProviderReceipt, AliasterError> {
        let thread_id = entry
            .provider_thread_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| rest::gmail_error("gmail thread not found"))?;
        let token = self.bearer().await?;
        let messages = self.rest.get_thread(&token, thread_id).await?;
        let last = messages
            .last()
            .ok_or_else(|| rest::gmail_error("gmail thread not found"))?;
        let headers = mail_headers(last);
        let reply_to = if let Some(pinned) = entry.authorized_reply_to.as_ref() {
            let address = pinned.expose().trim();
            if !address.contains('@') {
                return Err(rest::gmail_error("gmail reply failed"));
            }
            address.to_string()
        } else {
            let transport_to = entry
                .transport_to
                .as_ref()
                .map(|address| address.expose().to_string());
            reply_recipient(&messages, transport_to.as_deref())?
        };
        let prior_id = header_values(&last_header_pairs(last), "message-id")
            .into_iter()
            .next()
            .map(str::to_string);
        let prior_refs = header_values(&last_header_pairs(last), "references")
            .into_iter()
            .next()
            .map(str::to_string);
        let (in_reply_to, references) = match (prior_id, prior_refs) {
            (Some(message_id), Some(references)) if !references.is_empty() => {
                let joined = format!("{references} {message_id}");
                (Some(message_id), Some(joined))
            }
            (Some(message_id), _) => (Some(message_id.clone()), Some(message_id)),
            (None, Some(references)) => (None, Some(references)),
            (None, None) => (None, None),
        };
        let message_id = if entry.outbound_message_id.trim().is_empty() {
            outbound_rfc822_message_id(&entry.request_id)?
        } else {
            entry.outbound_message_id.trim().to_string()
        };
        let subject = headers.subject.clone();
        let raw = mime::encode_raw(&mime::render(&MimeMessage {
            to: reply_to,
            subject,
            body: mime::sanitize_body(entry.body.as_deref().unwrap_or("")),
            message_id,
            in_reply_to,
            references,
        }));
        self.rest.send_raw(&token, &raw, Some(thread_id)).await
    }

    async fn reply_address(
        &self,
        provider_thread_id: &str,
        stored_hop: Option<&str>,
    ) -> Result<HiddenTransportAddress, AliasterError> {
        let thread_id = provider_thread_id.trim();
        if thread_id.is_empty() {
            return Err(rest::gmail_error("gmail thread not found"));
        }
        let token = self.bearer().await?;
        let messages = self.rest.get_thread(&token, thread_id).await?;
        let address = reply_recipient(&messages, stored_hop)?;
        Ok(HiddenTransportAddress::new(address))
    }

    async fn find_by_rfc_message_id(
        &self,
        rfc_message_id: &str,
    ) -> Result<Option<ProviderReceipt>, AliasterError> {
        let marker = rfc_message_id
            .trim()
            .trim_matches(|ch| ch == '<' || ch == '>');
        if marker.is_empty() {
            return Ok(None);
        }
        let token = self.bearer().await?;
        let hits = self
            .rest
            .list_messages(&token, &format!("rfc822msgid:{marker}"))
            .await?;
        let Some((id, thread)) = hits.into_iter().next() else {
            return Ok(None);
        };
        if thread.is_empty() {
            return Err(rest::gmail_error(
                "gmail search returned an invalid payload",
            ));
        }
        Ok(Some(ProviderReceipt {
            provider_message_id: id,
            provider_thread_id: thread,
        }))
    }

    async fn get_thread(
        &self,
        provider_thread_id: &str,
        identity: &Identity,
    ) -> Result<RawThreadView, AliasterError> {
        let thread_id = provider_thread_id.trim();
        if thread_id.is_empty() {
            return Err(rest::gmail_error("gmail thread not found"));
        }
        let token = self.bearer().await?;
        let messages = self.rest.get_thread(&token, thread_id).await?;
        let projected: Vec<(Vec<String>, RawMessageView)> = messages
            .iter()
            .map(|message| self.project(message, identity))
            .collect();
        let in_scope = self.known_thread_ids.contains(thread_id)
            || projected.iter().any(|(scope, message)| {
                isolation::identity_can_see(
                    scope,
                    &message.provider_thread_id,
                    &identity.public_alias,
                    &self.known_thread_ids,
                )
            });
        if !in_scope {
            return Err(rest::gmail_error("gmail thread not found"));
        }
        let views: Vec<RawMessageView> = projected.into_iter().map(|(_, view)| view).collect();
        let subject = views.iter().find_map(|message| message.subject.clone());
        let snippet = views.iter().find_map(|message| message.snippet.clone());
        let mut participants = Vec::new();
        let mut labels = Vec::new();
        for message in &views {
            for participant in &message.raw_participants {
                if !participants.iter().any(|seen| seen == participant) {
                    participants.push(participant.clone());
                }
            }
            for label in &message.labels {
                if !labels.iter().any(|seen| seen == label) {
                    labels.push(label.clone());
                }
            }
        }
        Ok(RawThreadView {
            provider_thread_id: thread_id.to_string(),
            subject,
            snippet,
            raw_participants: participants,
            labels,
            messages: views,
        })
    }

    async fn search(
        &self,
        query: &str,
        identity: &Identity,
    ) -> Result<Vec<RawMessageView>, AliasterError> {
        let token = self.bearer().await?;
        let refs = self.rest.list_messages(&token, query).await?;
        let mut visible = Vec::new();
        for (id, _) in refs {
            let message = self.rest.get_message(&token, &id).await?;
            let (scope, view) = self.project(&message, identity);
            if isolation::identity_can_see(
                &scope,
                &view.provider_thread_id,
                &identity.public_alias,
                &self.known_thread_ids,
            ) {
                visible.push(view);
            }
        }
        Ok(visible)
    }
}

/// One message reduced to the fields [`select_reply_address`] reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyCandidate {
    pub outbound: bool,
    pub from: Option<String>,
    pub to: Option<String>,
}

/// Inbound mail is answered at its From addr-spec. A follow-up whose latest
/// message is outbound goes to `stored_hop` when that hop is an address,
/// otherwise to the outbound To addr-spec, otherwise to the previous inbound
/// From. This does not write to the provider.
pub fn select_reply_address(
    messages: &[ReplyCandidate],
    stored_hop: Option<&str>,
) -> Result<String, AliasterError> {
    let last = messages
        .last()
        .ok_or_else(|| rest::gmail_error("gmail thread not found"))?;
    if last.outbound {
        if let Some(hop) = stored_hop.map(str::trim).filter(|addr| addr.contains('@')) {
            return Ok(hop.to_string());
        }
        if let Some(addr) = last.to.as_deref().filter(|addr| addr.contains('@')) {
            return Ok(addr.to_string());
        }
        for message in messages.iter().rev().skip(1) {
            if !message.outbound {
                if let Some(addr) = message.from.as_deref().filter(|addr| addr.contains('@')) {
                    return Ok(addr.to_string());
                }
            }
        }
        return Err(rest::gmail_error("gmail reply failed"));
    }
    last.from
        .as_deref()
        .filter(|addr| addr.contains('@'))
        .map(str::to_string)
        .ok_or_else(|| rest::gmail_error("gmail reply failed"))
}

/// Inbound mail is answered at its From addr-spec. A follow-up whose latest
/// message is one we sent (Gmail `SENT`) goes to the prepared reverse-alias
/// hop, not back to the mailbox that appears in From.
fn reply_recipient(
    messages: &[GmailMessage],
    transport_to: Option<&str>,
) -> Result<String, AliasterError> {
    let candidates = messages
        .iter()
        .map(|message| ReplyCandidate {
            outbound: message_is_outbound(message),
            from: first_addr(&mail_headers(message).from),
            to: first_addr(&mail_headers(message).to),
        })
        .collect::<Vec<_>>();
    select_reply_address(&candidates, transport_to)
}

fn message_is_outbound(message: &GmailMessage) -> bool {
    message
        .labels
        .iter()
        .any(|label| label.eq_ignore_ascii_case("SENT"))
}

fn first_addr(values: &[String]) -> Option<String> {
    values.iter().find_map(|value| {
        isolation::scope_addresses(&MailHeaders {
            from: vec![value.clone()],
            ..MailHeaders::default()
        })
        .into_iter()
        .next()
        .filter(|addr| addr.contains('@'))
    })
}

fn mail_headers(message: &GmailMessage) -> MailHeaders {
    let pairs = &message.headers;
    MailHeaders {
        from: owned(header_values(pairs, "from")),
        sender: owned(header_values(pairs, "sender")),
        to: owned(header_values(pairs, "to")),
        cc: owned(header_values(pairs, "cc")),
        subject: header_values(pairs, "subject")
            .into_iter()
            .next()
            .map(str::to_string),
        snippet: message.snippet.clone(),
        labels: message.labels.clone(),
    }
}

fn last_header_pairs(message: &GmailMessage) -> Vec<(String, String)> {
    message.headers.clone()
}

fn owned(values: Vec<&str>) -> Vec<String> {
    values.into_iter().map(str::to_string).collect()
}

fn lock_error() -> AliasterError {
    AliasterError::new(ErrorCode::InternalError, "gmail credential lock failed")
}
