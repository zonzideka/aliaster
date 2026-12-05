//! In-memory and file-backed doubles for `ALIASTER_GMAIL_FAKE`.
//!
//! Neither double opens a socket. The reverse-alias hop is not written to
//! the mailbox file. Counts and message summaries are mode 0600.

use aliaster_core::{
    AliasCapability, AliasProvider, AliasSpec, AliasterError, ErrorCode, HiddenTransportAddress,
    Identity, InternalAliasRef, InternalRoute, MailTransport, OutboxEntry, ProviderReceipt,
    RawMessageView, RawThreadView, TransportCapability,
};
use aliaster_engine::product_alias_capabilities;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredMessage {
    provider_message_id: String,
    provider_thread_id: String,
    subject: Option<String>,
    snippet: Option<String>,
    raw_participants: Vec<String>,
    scope_addresses: Vec<String>,
    labels: Vec<String>,
    rfc_message_id: Option<String>,
    #[serde(default)]
    outbound: bool,
    #[serde(default)]
    from_addr: Option<String>,
    #[serde(default)]
    to_addr: Option<String>,
}

impl StoredMessage {
    fn view(&self) -> RawMessageView {
        RawMessageView {
            provider_message_id: self.provider_message_id.clone(),
            provider_thread_id: self.provider_thread_id.clone(),
            subject: self.subject.clone(),
            snippet: self.snippet.clone(),
            raw_participants: self.raw_participants.clone(),
            scope_addresses: self.scope_addresses.clone(),
            labels: self.labels.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct MailboxFile {
    next: u64,
    sends: u64,
    replies: u64,
    messages: Vec<StoredMessage>,
}

#[derive(Debug, Default)]
struct MailboxInner {
    next: u64,
    sends: u64,
    replies: u64,
    messages: Vec<StoredMessage>,
}

impl MailboxInner {
    fn from_file(file: MailboxFile) -> Self {
        Self {
            next: file.next,
            sends: file.sends,
            replies: file.replies,
            messages: file.messages,
        }
    }

    fn to_file(&self) -> MailboxFile {
        MailboxFile {
            next: self.next,
            sends: self.sends,
            replies: self.replies,
            messages: self.messages.clone(),
        }
    }
}

/// Shared mailbox the tests can seed while the server holds the transport.
#[derive(Clone, Default)]
pub struct MailboxHandle {
    inner: Arc<Mutex<MailboxInner>>,
}

impl MailboxHandle {
    pub fn seed(&self, message: RawMessageView) {
        let mut inner = self.inner.lock().expect("mailbox");
        let from_addr = message.raw_participants.first().cloned();
        let to_addr = message.raw_participants.get(1).cloned();
        inner.messages.push(StoredMessage {
            provider_message_id: message.provider_message_id,
            provider_thread_id: message.provider_thread_id,
            subject: message.subject,
            snippet: message.snippet,
            raw_participants: message.raw_participants,
            scope_addresses: message.scope_addresses,
            labels: message.labels,
            rfc_message_id: None,
            outbound: false,
            from_addr,
            to_addr,
        });
    }

    pub fn sends(&self) -> u64 {
        self.inner.lock().expect("mailbox").sends
    }

    pub fn replies(&self) -> u64 {
        self.inner.lock().expect("mailbox").replies
    }
}

fn capabilities() -> BTreeSet<TransportCapability> {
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

fn alias_for<'a>(aliases: &'a BTreeMap<String, String>, identity: Option<&str>) -> &'a str {
    identity
        .and_then(|name| aliases.get(name))
        .map(String::as_str)
        .unwrap_or("")
}

fn record_send(
    inner: &mut MailboxInner,
    entry: &OutboxEntry,
    aliases: &BTreeMap<String, String>,
    reply: bool,
) -> ProviderReceipt {
    inner.next += 1;
    let n = inner.next;
    let (message_id, thread_id) = if reply {
        inner.replies += 1;
        let thread = entry
            .provider_thread_id
            .clone()
            .unwrap_or_else(|| format!("gth-{n}"));
        (format!("gmsg-reply-{n}"), thread)
    } else {
        inner.sends += 1;
        (format!("gmsg-{n}"), format!("gth-{n}"))
    };
    let alias = alias_for(aliases, entry.identity.as_deref()).to_string();
    let from_addr = if alias.is_empty() {
        None
    } else {
        Some(alias.clone())
    };
    let to_addr = entry
        .transport_to
        .as_ref()
        .map(|address| address.expose().trim().to_string())
        .filter(|address| address.contains('@'))
        .or_else(|| {
            entry
                .recipient
                .as_deref()
                .map(str::trim)
                .filter(|address| address.contains('@'))
                .map(str::to_string)
        });
    let mut participants = Vec::new();
    let mut scope = Vec::new();
    if !alias.is_empty() {
        participants.push(alias.clone());
        scope.push(alias);
    }
    if let Some(recipient) = entry
        .recipient
        .as_ref()
        .map(|value| value.trim().to_string())
    {
        if !recipient.is_empty() {
            participants.push(recipient);
        }
    }
    inner.messages.push(StoredMessage {
        provider_message_id: message_id.clone(),
        provider_thread_id: thread_id.clone(),
        subject: entry.subject.clone(),
        snippet: entry.body.clone().or_else(|| entry.subject.clone()),
        raw_participants: participants,
        scope_addresses: scope,
        labels: vec!["INBOX".to_string()],
        rfc_message_id: Some(entry.outbound_message_id.clone()),
        outbound: true,
        from_addr,
        to_addr,
    });
    ProviderReceipt {
        provider_message_id: message_id,
        provider_thread_id: thread_id,
    }
}

fn query_matches(message: &StoredMessage, query: &str) -> bool {
    let query = query.trim().to_ascii_lowercase();
    if query.is_empty() {
        return true;
    }
    let mut haystack = String::new();
    if let Some(subject) = &message.subject {
        haystack.push_str(subject);
        haystack.push(' ');
    }
    if let Some(snippet) = &message.snippet {
        haystack.push_str(snippet);
        haystack.push(' ');
    }
    for participant in &message.raw_participants {
        haystack.push_str(participant);
        haystack.push(' ');
    }
    haystack.to_ascii_lowercase().contains(&query)
}

fn fake_reply_address(
    inner: &MailboxInner,
    provider_thread_id: &str,
    stored_hop: Option<&str>,
) -> Result<HiddenTransportAddress, AliasterError> {
    let messages: Vec<&StoredMessage> = inner
        .messages
        .iter()
        .filter(|message| message.provider_thread_id == provider_thread_id)
        .collect();
    let address = select_fake_reply(&messages, stored_hop)?;
    Ok(HiddenTransportAddress::new(address))
}

/// Same rule as `select_reply_address`: inbound From, or the stored hop when
/// the latest message is one we sent.
fn select_fake_reply(
    messages: &[&StoredMessage],
    stored_hop: Option<&str>,
) -> Result<String, AliasterError> {
    let last = messages.last().ok_or_else(|| {
        AliasterError::new(ErrorCode::GmailAdapterError, "gmail thread not found")
    })?;
    if last.outbound {
        if let Some(hop) = stored_hop
            .map(str::trim)
            .filter(|address| address.contains('@'))
        {
            return Ok(hop.to_string());
        }
        if let Some(address) = last
            .to_addr
            .as_deref()
            .filter(|address| address.contains('@'))
        {
            return Ok(address.to_string());
        }
        for message in messages.iter().rev().skip(1) {
            if !message.outbound {
                if let Some(address) = message
                    .from_addr
                    .as_deref()
                    .filter(|address| address.contains('@'))
                {
                    return Ok(address.to_string());
                }
            }
        }
        return Err(AliasterError::new(
            ErrorCode::GmailAdapterError,
            "gmail reply failed",
        ));
    }
    last.from_addr
        .as_deref()
        .filter(|address| address.contains('@'))
        .map(str::to_string)
        .ok_or_else(|| AliasterError::new(ErrorCode::GmailAdapterError, "gmail reply failed"))
}

fn thread_view(
    inner: &MailboxInner,
    provider_thread_id: &str,
) -> Result<RawThreadView, AliasterError> {
    let messages: Vec<_> = inner
        .messages
        .iter()
        .filter(|message| message.provider_thread_id == provider_thread_id)
        .map(StoredMessage::view)
        .collect();
    if messages.is_empty() {
        return Err(AliasterError::new(
            ErrorCode::GmailAdapterError,
            "thread is not available",
        ));
    }
    let subject = messages.iter().find_map(|message| message.subject.clone());
    let snippet = messages.iter().find_map(|message| message.snippet.clone());
    let mut participants = Vec::new();
    for message in &messages {
        for participant in &message.raw_participants {
            if !participants
                .iter()
                .any(|existing: &String| existing == participant)
            {
                participants.push(participant.clone());
            }
        }
    }
    Ok(RawThreadView {
        provider_thread_id: provider_thread_id.to_string(),
        subject,
        snippet,
        raw_participants: participants,
        labels: vec!["INBOX".to_string()],
        messages,
    })
}

fn find_rfc(inner: &MailboxInner, rfc_message_id: &str) -> Option<ProviderReceipt> {
    let needle = rfc_message_id.trim();
    inner.messages.iter().find_map(|message| {
        if message.rfc_message_id.as_deref() == Some(needle) {
            Some(ProviderReceipt {
                provider_message_id: message.provider_message_id.clone(),
                provider_thread_id: message.provider_thread_id.clone(),
            })
        } else {
            None
        }
    })
}

/// Process-local mailbox. Tests share [`MailboxHandle`].
pub struct RecordingTransport {
    mailbox: MailboxHandle,
    aliases: BTreeMap<String, String>,
}

impl RecordingTransport {
    pub fn new(aliases: BTreeMap<String, String>) -> (Self, MailboxHandle) {
        let handle = MailboxHandle::default();
        (
            Self {
                mailbox: handle.clone(),
                aliases,
            },
            handle,
        )
    }
}

#[async_trait]
impl MailTransport for RecordingTransport {
    fn driver(&self) -> &'static str {
        "gmail"
    }

    fn capabilities(&self) -> BTreeSet<TransportCapability> {
        capabilities()
    }

    async fn send(&self, entry: &OutboxEntry) -> Result<ProviderReceipt, AliasterError> {
        let mut inner = self.mailbox.inner.lock().expect("mailbox");
        Ok(record_send(&mut inner, entry, &self.aliases, false))
    }

    async fn reply(&self, entry: &OutboxEntry) -> Result<ProviderReceipt, AliasterError> {
        if entry
            .provider_thread_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .is_none()
        {
            return Err(AliasterError::new(
                ErrorCode::GmailAdapterError,
                "gmail thread not found",
            ));
        }
        let mut inner = self.mailbox.inner.lock().expect("mailbox");
        Ok(record_send(&mut inner, entry, &self.aliases, true))
    }

    async fn reply_address(
        &self,
        provider_thread_id: &str,
        stored_hop: Option<&str>,
    ) -> Result<HiddenTransportAddress, AliasterError> {
        let inner = self.mailbox.inner.lock().expect("mailbox");
        fake_reply_address(&inner, provider_thread_id, stored_hop)
    }

    async fn find_by_rfc_message_id(
        &self,
        rfc_message_id: &str,
    ) -> Result<Option<ProviderReceipt>, AliasterError> {
        let inner = self.mailbox.inner.lock().expect("mailbox");
        Ok(find_rfc(&inner, rfc_message_id))
    }

    async fn get_thread(
        &self,
        provider_thread_id: &str,
        _identity: &Identity,
    ) -> Result<RawThreadView, AliasterError> {
        let inner = self.mailbox.inner.lock().expect("mailbox");
        thread_view(&inner, provider_thread_id)
    }

    async fn search(
        &self,
        query: &str,
        _identity: &Identity,
    ) -> Result<Vec<RawMessageView>, AliasterError> {
        let inner = self.mailbox.inner.lock().expect("mailbox");
        Ok(inner
            .messages
            .iter()
            .filter(|message| query_matches(message, query))
            .map(StoredMessage::view)
            .collect())
    }
}

/// Mailbox that survives across `mail call` processes. Mode 0600. No reverse alias.
pub struct FileMailbox {
    path: PathBuf,
    aliases: BTreeMap<String, String>,
}

impl FileMailbox {
    pub fn open(
        path: impl Into<PathBuf>,
        aliases: BTreeMap<String, String>,
    ) -> Result<Self, AliasterError> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|_| io_error())?;
            let mut perms = fs::metadata(parent).map_err(|_| io_error())?.permissions();
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o700);
            fs::set_permissions(parent, perms).map_err(|_| io_error())?;
        }
        let mailbox = Self { path, aliases };
        if !mailbox.path.exists() {
            mailbox.store(&MailboxInner::default())?;
        }
        Ok(mailbox)
    }

    pub fn sends(&self) -> Result<u64, AliasterError> {
        Ok(self.load()?.sends)
    }

    fn load(&self) -> Result<MailboxInner, AliasterError> {
        if !self.path.exists() {
            return Ok(MailboxInner::default());
        }
        let mut file = fs::File::open(&self.path).map_err(|_| io_error())?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(|_| io_error())?;
        if bytes.is_empty() {
            return Ok(MailboxInner::default());
        }
        let parsed: MailboxFile = serde_json::from_slice(&bytes).map_err(|_| io_error())?;
        Ok(MailboxInner::from_file(parsed))
    }

    fn store(&self, inner: &MailboxInner) -> Result<(), AliasterError> {
        let bytes = serde_json::to_vec_pretty(&inner.to_file()).map_err(|_| io_error())?;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&self.path)
            .map_err(|_| io_error())?;
        file.write_all(&bytes).map_err(|_| io_error())?;
        file.sync_all().map_err(|_| io_error())?;
        Ok(())
    }

    fn update<T>(
        &self,
        body: impl FnOnce(&mut MailboxInner) -> Result<T, AliasterError>,
    ) -> Result<T, AliasterError> {
        let mut inner = self.load()?;
        let value = body(&mut inner)?;
        self.store(&inner)?;
        Ok(value)
    }
}

fn io_error() -> AliasterError {
    AliasterError::new(ErrorCode::GmailAdapterError, "gmail operation failed")
}

#[async_trait]
impl MailTransport for FileMailbox {
    fn driver(&self) -> &'static str {
        "gmail"
    }

    fn capabilities(&self) -> BTreeSet<TransportCapability> {
        capabilities()
    }

    async fn send(&self, entry: &OutboxEntry) -> Result<ProviderReceipt, AliasterError> {
        let aliases = self.aliases.clone();
        self.update(|inner| Ok(record_send(inner, entry, &aliases, false)))
    }

    async fn reply(&self, entry: &OutboxEntry) -> Result<ProviderReceipt, AliasterError> {
        if entry
            .provider_thread_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .is_none()
        {
            return Err(AliasterError::new(
                ErrorCode::GmailAdapterError,
                "gmail thread not found",
            ));
        }
        let aliases = self.aliases.clone();
        self.update(|inner| Ok(record_send(inner, entry, &aliases, true)))
    }

    async fn reply_address(
        &self,
        provider_thread_id: &str,
        stored_hop: Option<&str>,
    ) -> Result<HiddenTransportAddress, AliasterError> {
        fake_reply_address(&self.load()?, provider_thread_id, stored_hop)
    }

    async fn find_by_rfc_message_id(
        &self,
        rfc_message_id: &str,
    ) -> Result<Option<ProviderReceipt>, AliasterError> {
        Ok(find_rfc(&self.load()?, rfc_message_id))
    }

    async fn get_thread(
        &self,
        provider_thread_id: &str,
        _identity: &Identity,
    ) -> Result<RawThreadView, AliasterError> {
        thread_view(&self.load()?, provider_thread_id)
    }

    async fn search(
        &self,
        query: &str,
        _identity: &Identity,
    ) -> Result<Vec<RawMessageView>, AliasterError> {
        let inner = self.load()?;
        Ok(inner
            .messages
            .iter()
            .filter(|message| query_matches(message, query))
            .map(StoredMessage::view)
            .collect())
    }
}

/// Alias provider that never leaves the process. The hop address is fixed and
/// is recorded only inside the engine's transport-address table.
pub struct FileAliasProvider {
    path: PathBuf,
    /// When set, `bind_correspondent` returns an address the engine rejects.
    pub fail_closed: bool,
}

impl FileAliasProvider {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AliasterError> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|_| provider_io())?;
        }
        let provider = Self {
            path,
            fail_closed: false,
        };
        if !provider.path.exists() {
            provider.store(0)?;
        }
        Ok(provider)
    }

    pub fn binds(&self) -> Result<u64, AliasterError> {
        self.load()
    }

    fn load(&self) -> Result<u64, AliasterError> {
        if !self.path.exists() {
            return Ok(0);
        }
        let text = fs::read_to_string(&self.path).map_err(|_| provider_io())?;
        let value: serde_json::Value = serde_json::from_str(&text).map_err(|_| provider_io())?;
        Ok(value
            .get("binds")
            .and_then(|item| item.as_u64())
            .unwrap_or(0))
    }

    fn store(&self, binds: u64) -> Result<(), AliasterError> {
        let bytes =
            serde_json::to_vec(&serde_json::json!({"binds": binds})).map_err(|_| provider_io())?;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&self.path)
            .map_err(|_| provider_io())?;
        file.write_all(&bytes).map_err(|_| provider_io())?;
        Ok(())
    }
}

fn provider_io() -> AliasterError {
    AliasterError::new(
        ErrorCode::AliasProviderError,
        "alias provider operation failed",
    )
}

#[async_trait]
impl AliasProvider for FileAliasProvider {
    fn driver(&self) -> &'static str {
        "simplelogin"
    }

    fn capabilities(&self) -> BTreeSet<AliasCapability> {
        product_alias_capabilities()
    }

    async fn create_alias(&self, _spec: &AliasSpec) -> Result<InternalAliasRef, AliasterError> {
        Err(AliasterError::new(
            ErrorCode::AliasProviderError,
            "alias provider operation failed",
        ))
    }

    async fn disable_alias(&self, _alias_ref: &InternalAliasRef) -> Result<(), AliasterError> {
        Ok(())
    }

    async fn enable_alias(&self, _alias_ref: &InternalAliasRef) -> Result<(), AliasterError> {
        Ok(())
    }

    async fn delete_alias(&self, _alias_ref: &InternalAliasRef) -> Result<(), AliasterError> {
        Ok(())
    }

    async fn bind_correspondent(
        &self,
        _alias_ref: &InternalAliasRef,
        correspondent_email: &str,
    ) -> Result<InternalRoute, AliasterError> {
        let binds = self.load()?.saturating_add(1);
        self.store(binds)?;
        let address = if self.fail_closed {
            "not-an-address".to_string()
        } else {
            "ra+paper@simplelogin.co".to_string()
        };
        Ok(InternalRoute {
            correspondent_address: correspondent_email.to_string(),
            transport_address: HiddenTransportAddress::new(address),
            existed: false,
            provider_contact_id: None,
        })
    }
}

/// In-memory provider for contract tests. `binds` counts correspondent hops.
#[derive(Clone)]
pub struct MemoryAliasProvider {
    binds: Arc<std::sync::atomic::AtomicU64>,
    fail_closed: bool,
}

impl MemoryAliasProvider {
    pub fn new() -> Self {
        Self {
            binds: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            fail_closed: false,
        }
    }

    pub fn failing() -> Self {
        Self {
            binds: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            fail_closed: true,
        }
    }

    pub fn binds(&self) -> u64 {
        self.binds.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Default for MemoryAliasProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl AliasProvider for MemoryAliasProvider {
    fn driver(&self) -> &'static str {
        "simplelogin"
    }

    fn capabilities(&self) -> BTreeSet<AliasCapability> {
        product_alias_capabilities()
    }

    async fn create_alias(&self, _spec: &AliasSpec) -> Result<InternalAliasRef, AliasterError> {
        Err(AliasterError::new(
            ErrorCode::AliasProviderError,
            "alias provider operation failed",
        ))
    }

    async fn disable_alias(&self, _alias_ref: &InternalAliasRef) -> Result<(), AliasterError> {
        Ok(())
    }

    async fn enable_alias(&self, _alias_ref: &InternalAliasRef) -> Result<(), AliasterError> {
        Ok(())
    }

    async fn delete_alias(&self, _alias_ref: &InternalAliasRef) -> Result<(), AliasterError> {
        Ok(())
    }

    async fn bind_correspondent(
        &self,
        _alias_ref: &InternalAliasRef,
        correspondent_email: &str,
    ) -> Result<InternalRoute, AliasterError> {
        self.binds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let address = if self.fail_closed {
            "not-an-address"
        } else {
            "ra+paper@simplelogin.co"
        };
        Ok(InternalRoute {
            correspondent_address: correspondent_email.to_string(),
            transport_address: HiddenTransportAddress::new(address),
            existed: false,
            provider_contact_id: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aliaster_core::{OperationKind, OperationState};

    fn entry(recipient: &str, thread: Option<&str>) -> OutboxEntry {
        OutboxEntry {
            request_id: "req-1".to_string(),
            case_id: "case-1".to_string(),
            kind: OperationKind::SendMail,
            state: OperationState::Sending,
            agent: "planner".to_string(),
            outbound_message_id: "<mi-test@aliaster.invalid>".to_string(),
            identity: Some("paper".to_string()),
            identity_id: None,
            mailbox: None,
            mailbox_account: None,
            recipient: Some(recipient.to_string()),
            source_thread_id: thread.map(str::to_string),
            subject: Some("Hello".to_string()),
            body: Some("Body".to_string()),
            transport_to: Some(HiddenTransportAddress::new("ra+paper@simplelogin.co")),
            authorized_reply_to: None,
            provider_message_id: None,
            provider_thread_id: thread.map(str::to_string),
            service_message_id: None,
            service_thread_id: None,
            policy_decision: None,
            error_code: None,
            error_class: None,
            created_at: "2026-12-01T00:00:00Z".to_string(),
            updated_at: "2026-12-01T00:00:00Z".to_string(),
        }
    }

    #[tokio::test]
    async fn reply_address_uses_the_stored_hop_or_the_inbound_from() {
        let aliases = BTreeMap::from([("paper".to_string(), "paper@example.edu".to_string())]);
        let (transport, mailbox) = RecordingTransport::new(aliases.clone());
        mailbox.seed(RawMessageView {
            provider_message_id: "m-in".to_string(),
            provider_thread_id: "t-in".to_string(),
            subject: Some("Hello".to_string()),
            snippet: None,
            raw_participants: vec!["vendor@example.com".to_string()],
            scope_addresses: Vec::new(),
            labels: vec!["INBOX".to_string()],
        });
        let inbound = transport
            .reply_address("t-in", Some("ra+paper@simplelogin.co"))
            .await
            .expect("inbound");
        assert_eq!(inbound.expose(), "vendor@example.com");

        let receipt = transport
            .send(&entry("vendor@example.com", None))
            .await
            .expect("send");
        let outbound = transport
            .reply_address(&receipt.provider_thread_id, Some("ra+paper@simplelogin.co"))
            .await
            .expect("outbound");
        assert_eq!(outbound.expose(), "ra+paper@simplelogin.co");

        let dir = std::env::temp_dir().join(format!("aliaster-mb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mailbox dir");
        let path = dir.join("mailbox.json");
        let file_box = FileMailbox::open(&path, aliases).expect("file mailbox");
        let receipt = file_box
            .send(&entry("vendor@example.com", None))
            .await
            .expect("file send");
        let filed = file_box
            .reply_address(&receipt.provider_thread_id, Some("ra+paper@simplelogin.co"))
            .await
            .expect("file hop");
        assert_eq!(filed.expose(), "ra+paper@simplelogin.co");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
