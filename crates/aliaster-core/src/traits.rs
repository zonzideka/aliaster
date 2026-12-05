//! Capability-modeled transport, alias provider, and secret source traits.
//!
//! M0 defines the contracts only. No network, SQLite, or secret backend is
//! implemented in this crate.

use crate::error::AliasterError;
use crate::identity::Identity;
use crate::outbox::{HiddenTransportAddress, OutboxEntry};
use async_trait::async_trait;
use std::collections::BTreeSet;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportCapability {
    ReadMessages,
    SearchMessages,
    SendMessage,
    ReplyThread,
    NativeThreadRef,
    SetMessageId,
    ReconcileMessageId,
    Attachments,
}

#[derive(Debug, Clone)]
pub struct ProviderReceipt {
    pub provider_message_id: String,
    pub provider_thread_id: String,
}

#[derive(Debug, Clone)]
pub struct RawMessageView {
    pub provider_message_id: String,
    pub provider_thread_id: String,
    pub subject: Option<String>,
    pub snippet: Option<String>,
    pub raw_participants: Vec<String>,
    pub scope_addresses: Vec<String>,
    pub labels: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RawThreadView {
    pub provider_thread_id: String,
    pub subject: Option<String>,
    pub snippet: Option<String>,
    pub raw_participants: Vec<String>,
    pub labels: Vec<String>,
    pub messages: Vec<RawMessageView>,
}

#[async_trait]
pub trait MailTransport: Send + Sync {
    fn driver(&self) -> &'static str;
    fn capabilities(&self) -> BTreeSet<TransportCapability>;
    async fn send(&self, entry: &OutboxEntry) -> Result<ProviderReceipt, AliasterError>;
    async fn reply(&self, entry: &OutboxEntry) -> Result<ProviderReceipt, AliasterError>;
    /// Address `reply` would put in To, with no provider write.
    ///
    /// `stored_hop` is the prepared reverse-alias hop. It is used only when
    /// the latest message is outbound. The returned value may be that hop or
    /// a raw From addr-spec. Callers resolve it before any agent payload.
    async fn reply_address(
        &self,
        provider_thread_id: &str,
        stored_hop: Option<&str>,
    ) -> Result<HiddenTransportAddress, AliasterError>;
    async fn find_by_rfc_message_id(
        &self,
        rfc_message_id: &str,
    ) -> Result<Option<ProviderReceipt>, AliasterError>;
    async fn get_thread(
        &self,
        provider_thread_id: &str,
        identity: &Identity,
    ) -> Result<RawThreadView, AliasterError>;
    async fn search(
        &self,
        query: &str,
        identity: &Identity,
    ) -> Result<Vec<RawMessageView>, AliasterError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AliasCapability {
    CreateAlias,
    DeleteAlias,
    DisableAlias,
    CustomDomain,
    ForwardInbound,
    ReplyAsAlias,
    InitiateAsAlias,
    ContactIsolation,
    CorrespondentAddress,
}

#[derive(Debug, Clone)]
pub struct AliasSpec {
    pub local_part: Option<String>,
    pub domain: String,
    pub note: Option<String>,
    pub mailbox_email: Option<String>,
}

#[derive(Debug, Clone)]
pub struct InternalAliasRef {
    pub public_address: String,
    pub provider_alias_id: Option<String>,
    pub provider_selector: Option<String>,
}

#[derive(Debug, Clone)]
pub struct InternalRoute {
    pub correspondent_address: String,
    pub transport_address: HiddenTransportAddress,
    pub existed: bool,
    pub provider_contact_id: Option<String>,
}

#[async_trait]
pub trait AliasProvider: Send + Sync {
    fn driver(&self) -> &'static str;
    fn capabilities(&self) -> BTreeSet<AliasCapability>;
    async fn create_alias(&self, spec: &AliasSpec) -> Result<InternalAliasRef, AliasterError>;
    async fn disable_alias(&self, alias_ref: &InternalAliasRef) -> Result<(), AliasterError>;
    async fn enable_alias(&self, alias_ref: &InternalAliasRef) -> Result<(), AliasterError>;
    async fn delete_alias(&self, alias_ref: &InternalAliasRef) -> Result<(), AliasterError>;
    async fn bind_correspondent(
        &self,
        alias_ref: &InternalAliasRef,
        correspondent_email: &str,
    ) -> Result<InternalRoute, AliasterError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretKey {
    SimpleLoginApiKey,
    GmailOAuthSeed,
    GmailOAuthRefreshCache,
    McpHttpBearerToken,
}

pub trait SecretSource: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn resolve_secret(&self, key: SecretKey) -> Result<Zeroizing<Vec<u8>>, AliasterError>;
    fn secret_digest(&self, key: SecretKey) -> Result<String, AliasterError>;
}
