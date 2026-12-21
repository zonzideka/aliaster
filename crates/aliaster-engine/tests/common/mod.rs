//! Fixtures for engine tests. No socket and no vendor client.

#![allow(dead_code)]

use aliaster_core::{
    AliasCapability, AliasProvider, AliasSpec, AliasterError, ErrorCode, HiddenTransportAddress,
    Identity, InternalAliasRef, InternalRoute, MailTransport, OutboxEntry, ProviderReceipt,
    RawMessageView, RawThreadView, TransportCapability,
};
use aliaster_engine::{utc_today, EngineWorkspace, GateState, WorkspaceVerifier};
use aliaster_store::{BinaryBuild, CaseStore, NewOperation, OpenOptions, StartupPurpose};
use aliaster_transport_gmail::{select_reply_address, ReplyCandidate};
use async_trait::async_trait;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

pub fn sample_build() -> BinaryBuild {
    BinaryBuild::compose(
        "1.0.0",
        "274c44c000000000000000000000000000000000",
        "",
        "2026-12-01T10:00:00Z",
        1,
    )
}

pub fn identities_yaml(state: &str, quota: u64, extra_identity: bool) -> String {
    let notes = if extra_identity {
        "
  notes:
    alias: notes@example.edu
    mailbox: personal-gmail
    state: ACTIVE
    send_mode: allow
"
    } else {
        ""
    };
    format!(
        "identities:\n  paper:\n    alias: paper@example.edu\n    mailbox: personal-gmail\n    state: {state}\n    send_mode: allow\n{notes}mailboxes:\n  personal-gmail:\n    provider: gmail\n    account: personal-primary\npolicy:\n  timezone: UTC\n  grants:\n    planner:\n      - READ\n      - REPLY\n      - SEND\n  new_send_recipients:\n    mode: allow-all\n    allow_all_confirmed: true\n  daily_quota:\n    default: {quota}\n"
    )
}

pub struct WorkspaceFixture {
    pub root: PathBuf,
    pub _keep: tempfile::TempDir,
    pub store: CaseStore,
    pub workspace: EngineWorkspace,
}

pub fn open_workspace(yaml: &str) -> WorkspaceFixture {
    let keep = tempfile::tempdir().expect("tempdir");
    let root = keep.path().to_path_buf();
    std::fs::write(root.join("identities.yaml"), yaml).expect("write identities");
    let build = sample_build();
    let store =
        CaseStore::open(OpenOptions::new(&root, build.clone()).purpose(StartupPurpose::Business))
            .expect("open store");
    let workspace = EngineWorkspace {
        root: root.clone(),
        build,
        credential_seed_digests: vec!["fixture-seed-digest".to_string()],
    };
    WorkspaceFixture {
        root,
        _keep: keep,
        store,
        workspace,
    }
}

pub async fn verify_open(fixture: &mut WorkspaceFixture) {
    let probe = aliaster_engine::AcceptingProbe::new();
    let state = WorkspaceVerifier::verify(
        &mut fixture.store,
        &fixture.workspace,
        "operator",
        &probe,
        false,
    )
    .await
    .expect("verify");
    assert_eq!(state, GateState::VerifiedOpen);
    assert_eq!(probe.calls(), 1);
}

pub fn operation(request_id: &str, state: &str, kind: &str) -> NewOperation {
    NewOperation {
        request_id: request_id.to_string(),
        case_id: format!("case_{request_id}"),
        kind: kind.to_string(),
        state: state.to_string(),
        agent: "planner".to_string(),
        outbound_message_id: aliaster_core::outbound_rfc822_message_id(request_id).expect("marker"),
        identity: Some("paper".to_string()),
        identity_id: Some("idn:paper".to_string()),
        mailbox: Some("personal-gmail".to_string()),
        mailbox_account: Some("personal-primary".to_string()),
        recipient: Some("vendor@example.com".to_string()),
        source_thread_id: if kind == "reply_thread" {
            Some("gth-seed".to_string())
        } else {
            None
        },
        subject: if kind == "send_mail" {
            Some("Hello".to_string())
        } else {
            None
        },
        body: Some("Body".to_string()),
        provider_message_id: None,
        provider_thread_id: None,
        service_message_id: None,
        service_thread_id: None,
        policy_decision: Some(
            r#"{"allowed":true,"code":"allow","reason":"allow","principal":"planner"}"#.to_string(),
        ),
        error_code: None,
        error_class: None,
    }
}

pub fn quota_used(store: &CaseStore) -> i64 {
    store.quota_used("planner", &utc_today()).expect("quota")
}

#[derive(Clone)]
pub struct ReplySeed {
    pub from_addr: Option<String>,
    pub to_addr: Option<String>,
    pub outbound: bool,
}

pub struct FakeTransport {
    pub sends: AtomicUsize,
    pub replies: AtomicUsize,
    pub finds: AtomicUsize,
    pub find_hit: Mutex<Option<ProviderReceipt>>,
    pub search_messages: Mutex<Vec<RawMessageView>>,
    pub threads: Mutex<BTreeMap<String, RawThreadView>>,
    pub reply_threads: Mutex<BTreeMap<String, Vec<ReplySeed>>>,
    pub last_reply_to: Mutex<Option<String>>,
    /// After `reply_address` returns, replace the latest seeded From.
    pub reply_sender_swap: Mutex<Option<String>>,
    /// Replies that return an ambiguous provider result before any write is counted.
    pub ambiguous_replies: AtomicUsize,
}

impl FakeTransport {
    pub fn new() -> Self {
        Self {
            sends: AtomicUsize::new(0),
            replies: AtomicUsize::new(0),
            finds: AtomicUsize::new(0),
            find_hit: Mutex::new(None),
            search_messages: Mutex::new(Vec::new()),
            threads: Mutex::new(BTreeMap::new()),
            reply_threads: Mutex::new(BTreeMap::new()),
            last_reply_to: Mutex::new(None),
            reply_sender_swap: Mutex::new(None),
            ambiguous_replies: AtomicUsize::new(0),
        }
    }

    pub fn seed_reply_thread(&self, thread_id: &str, messages: Vec<ReplySeed>) {
        self.reply_threads
            .lock()
            .expect("reply threads")
            .insert(thread_id.to_string(), messages);
    }

    pub fn last_reply_to(&self) -> Option<String> {
        self.last_reply_to.lock().expect("reply to").clone()
    }

    pub fn sends(&self) -> usize {
        self.sends.load(Ordering::SeqCst)
    }

    pub fn replies(&self) -> usize {
        self.replies.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl MailTransport for FakeTransport {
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

    async fn send(&self, entry: &OutboxEntry) -> Result<ProviderReceipt, AliasterError> {
        assert!(entry.transport_to.is_some());
        let n = self.sends.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(ProviderReceipt {
            provider_message_id: format!("gmsg-{n}"),
            provider_thread_id: format!("gth-{n}"),
        })
    }

    async fn reply(&self, entry: &OutboxEntry) -> Result<ProviderReceipt, AliasterError> {
        if self.ambiguous_replies.load(Ordering::SeqCst) > 0 {
            self.ambiguous_replies.fetch_sub(1, Ordering::SeqCst);
            return Err(AliasterError::new(
                ErrorCode::AmbiguousProviderResult,
                "provider result is ambiguous",
            ));
        }
        let pinned = entry
            .authorized_reply_to
            .as_ref()
            .map(|address| address.expose().to_string())
            .filter(|address| address.contains('@'));
        let hinted = entry
            .transport_to
            .as_ref()
            .map(|address| address.expose().to_string())
            .filter(|address| address.contains('@'));
        *self.last_reply_to.lock().expect("reply to") = pinned.or(hinted);
        let thread = entry
            .provider_thread_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| {
                AliasterError::new(ErrorCode::GmailAdapterError, "gmail thread not found")
            })?;
        let n = self.replies.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(ProviderReceipt {
            provider_message_id: format!("gmsg-reply-{n}"),
            provider_thread_id: thread.to_string(),
        })
    }

    async fn reply_address(
        &self,
        provider_thread_id: &str,
        stored_hop: Option<&str>,
    ) -> Result<HiddenTransportAddress, AliasterError> {
        let swap = self.reply_sender_swap.lock().expect("swap").take();
        let mut threads = self.reply_threads.lock().expect("reply threads");
        let messages = threads.get(provider_thread_id).cloned().unwrap_or_default();
        let candidates = messages
            .iter()
            .map(|message| ReplyCandidate {
                outbound: message.outbound,
                from: message.from_addr.clone(),
                to: message.to_addr.clone(),
            })
            .collect::<Vec<_>>();
        let address = select_reply_address(&candidates, stored_hop)?;
        if let Some(replacement) = swap {
            if let Some(seeded) = threads.get_mut(provider_thread_id) {
                if let Some(last) = seeded.last_mut() {
                    last.from_addr = Some(replacement);
                }
            }
        }
        Ok(HiddenTransportAddress::new(address))
    }

    async fn find_by_rfc_message_id(
        &self,
        _rfc_message_id: &str,
    ) -> Result<Option<ProviderReceipt>, AliasterError> {
        self.finds.fetch_add(1, Ordering::SeqCst);
        Ok(self.find_hit.lock().expect("find").clone())
    }

    async fn get_thread(
        &self,
        provider_thread_id: &str,
        _identity: &Identity,
    ) -> Result<RawThreadView, AliasterError> {
        self.threads
            .lock()
            .expect("threads")
            .get(provider_thread_id)
            .cloned()
            .ok_or_else(|| {
                AliasterError::new(ErrorCode::GmailAdapterError, "thread is not available")
            })
    }

    async fn search(
        &self,
        _query: &str,
        _identity: &Identity,
    ) -> Result<Vec<RawMessageView>, AliasterError> {
        Ok(self.search_messages.lock().expect("search").clone())
    }
}

pub struct FakeProvider {
    pub binds: AtomicUsize,
}

impl FakeProvider {
    pub fn new() -> Self {
        Self {
            binds: AtomicUsize::new(0),
        }
    }

    pub fn binds(&self) -> usize {
        self.binds.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl AliasProvider for FakeProvider {
    fn driver(&self) -> &'static str {
        "simplelogin"
    }

    fn capabilities(&self) -> BTreeSet<AliasCapability> {
        aliaster_engine::product_alias_capabilities()
    }

    async fn create_alias(&self, _spec: &AliasSpec) -> Result<InternalAliasRef, AliasterError> {
        Err(AliasterError::new(
            ErrorCode::AliasProviderError,
            "create_alias is not used by these tests",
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
        self.binds.fetch_add(1, Ordering::SeqCst);
        Ok(InternalRoute {
            correspondent_address: correspondent_email.to_string(),
            transport_address: HiddenTransportAddress::new("ra+paper@simplelogin.co"),
            existed: false,
            provider_contact_id: Some("contact-fixture".to_string()),
        })
    }
}

pub fn message(
    message_id: &str,
    thread_id: &str,
    subject: &str,
    scope: &[&str],
    participants: &[&str],
) -> RawMessageView {
    RawMessageView {
        provider_message_id: message_id.to_string(),
        provider_thread_id: thread_id.to_string(),
        subject: Some(subject.to_string()),
        snippet: Some(subject.to_string()),
        raw_participants: participants
            .iter()
            .map(|item| (*item).to_string())
            .collect(),
        scope_addresses: scope.iter().map(|item| (*item).to_string()).collect(),
        labels: vec!["INBOX".to_string()],
    }
}

pub fn backdate(path: &Path, request_id: &str) {
    let conn = rusqlite::Connection::open(path).expect("open cases.db");
    conn.execute(
        "UPDATE operations SET updated_at = '2020-01-01T00:00:00+00:00' WHERE request_id = ?",
        [request_id],
    )
    .expect("backdate");
}
