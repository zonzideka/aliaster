//! Reply recipient enforcement. Allow-all is unchanged. Allowlist mode checks
//! the real counterpart of the address the transport would reply to, before
//! any provider write.

#[path = "common/mod.rs"]
mod support;

use aliaster_core::{
    address_digest, assert_agent_payload, parse_identities_yaml, AliasterError, ErrorCode,
    TransportAddressFilter, TransportCapability,
};
use aliaster_engine::{
    product_alias_capabilities, resubmit, AgentSendResult, MailService, PolicyGateway,
    ReplyRequest, SendRequest,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use support::{
    identities_yaml, open_workspace, quota_used, verify_open, FakeProvider, FakeTransport,
    ReplySeed, WorkspaceFixture,
};

const HOP: &str = "ra+paper@simplelogin.co";
const ALLOWED: &str = "vendor@example.com";
const STRANGER: &str = "stranger@evil.example";

fn allowlist_yaml(quota: u64) -> String {
    format!(
        "\
identities:
  paper:
    alias: paper@example.edu
    mailbox: personal-gmail
    state: ACTIVE
    send_mode: allow
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
policy:
  timezone: UTC
  grants:
    planner:
      - READ
      - REPLY
      - SEND
  new_send_recipients:
    mode: allowlist
    recipients:
      - {ALLOWED}
  daily_quota:
    default: {quota}
"
    )
}

fn scrub_filter() -> TransportAddressFilter {
    TransportAddressFilter::new(
        ["simplelogin.co"],
        [address_digest(HOP)],
        ["paper@example.edu"],
    )
}

fn assert_no_hop(payload: &Value) {
    assert_agent_payload(payload, &scrub_filter()).expect("agent payload");
    let text = payload.to_string();
    assert!(!text.contains("ra+"), "{text}");
    assert!(!text.contains("simplelogin"), "{text}");
    assert!(!text.contains("reverse_alias"), "{text}");
}

fn policy_payload(err: &AliasterError) -> Value {
    let (code, reason) = err.message.split_once(": ").expect("policy shape");
    json!({
        "error": "policy_denied",
        "message": reason,
        "policy_code": code,
    })
}

fn reply_request(thread_id: &str, request_id: &str) -> ReplyRequest {
    ReplyRequest {
        request_id: request_id.to_string(),
        thread_id: thread_id.to_string(),
        identity: Some("paper".to_string()),
        body: Some("Thanks".to_string()),
        case_id: None,
    }
}

fn inbound(from: &str) -> Vec<ReplySeed> {
    vec![ReplySeed {
        from_addr: Some(from.to_string()),
        to_addr: Some("paper@example.edu".to_string()),
        outbound: false,
    }]
}

fn outbound_latest() -> Vec<ReplySeed> {
    vec![
        ReplySeed {
            from_addr: Some(ALLOWED.to_string()),
            to_addr: Some("paper@example.edu".to_string()),
            outbound: false,
        },
        ReplySeed {
            from_addr: Some("mailbox@example.test".to_string()),
            to_addr: Some(HOP.to_string()),
            outbound: true,
        },
    ]
}

async fn opened(yaml: &str) -> (WorkspaceFixture, FakeTransport, FakeProvider) {
    let mut fixture = open_workspace(yaml);
    verify_open(&mut fixture).await;
    (fixture, FakeTransport::new(), FakeProvider::new())
}

async fn send_allowed(mail: &mut MailService<'_>) -> AgentSendResult {
    mail.send_mail(SendRequest {
        request_id: "send-1".to_string(),
        identity: "paper".to_string(),
        recipient: ALLOWED.to_string(),
        subject: Some("Hello".to_string()),
        body: Some("Body".to_string()),
        case_id: None,
    })
    .await
    .expect("send")
}

#[test]
fn allow_all_reply_decision_ignores_the_counterpart() {
    let allow_all = parse_identities_yaml(&identities_yaml("ACTIVE", 20, false)).expect("yaml");
    let allowlist = parse_identities_yaml(&allowlist_yaml(5)).expect("yaml");
    let identity = allow_all.identities[0].clone();
    let alias_caps = product_alias_capabilities();
    let transport_caps = BTreeSet::from([
        TransportCapability::SendMessage,
        TransportCapability::SetMessageId,
        TransportCapability::ReconcileMessageId,
        TransportCapability::ReplyThread,
        TransportCapability::NativeThreadRef,
    ]);
    let allow_gateway = PolicyGateway::new(allow_all.policy);
    let allowed = allow_gateway.authorize_reply(
        "planner",
        Some(&identity),
        &alias_caps,
        &transport_caps,
        Some(STRANGER),
    );
    assert!(allowed.allowed);
    assert_eq!(allowed.code, "allow");

    let list_gateway = PolicyGateway::new(allowlist.policy);
    let list_identity = allowlist.identities[0].clone();
    let send = list_gateway.authorize_send(
        "planner",
        STRANGER,
        Some(&list_identity),
        &alias_caps,
        &transport_caps,
    );
    let reply = list_gateway.authorize_reply(
        "planner",
        Some(&list_identity),
        &alias_caps,
        &transport_caps,
        Some(STRANGER),
    );
    assert!(!send.allowed);
    assert_eq!(reply.allowed, send.allowed);
    assert_eq!(reply.code, send.code);
    assert_eq!(reply.reason, send.reason);
    assert_eq!(reply.code, "deny_allowlist");
    assert_eq!(reply.reason, "recipient is not allowlisted");
}

#[tokio::test(flavor = "current_thread")]
async fn allow_all_reply_still_works() {
    let (mut fixture, transport, provider) = opened(&identities_yaml("ACTIVE", 20, false)).await;
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let sent = send_allowed(&mut mail).await;
    let replied = mail
        .reply_thread(reply_request(&sent.thread_id, "reply-allow-all"))
        .await
        .expect("allow-all reply");
    assert_eq!(transport.replies(), 1);
    assert_eq!(transport.sends(), 1);
    assert_no_hop(&replied.to_value());
    assert_no_hop(&sent.to_value());
}

#[tokio::test(flavor = "current_thread")]
async fn allowlist_allows_a_counterpart_resolved_from_the_inbound_from() {
    let (mut fixture, transport, provider) = opened(&allowlist_yaml(5)).await;
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let sent = send_allowed(&mut mail).await;
    drop(mail);
    transport.seed_reply_thread("gth-1", inbound(HOP));
    let before = quota_used(&fixture.store);
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let replied = mail
        .reply_thread(reply_request(&sent.thread_id, "reply-allowed"))
        .await
        .expect("allowed counterpart");
    drop(mail);
    assert_eq!(transport.replies(), 1);
    assert_eq!(quota_used(&fixture.store), before + 1);
    assert_no_hop(&replied.to_value());
    let row = fixture
        .store
        .get_operation("reply-allowed")
        .expect("row")
        .expect("stored");
    assert_eq!(row.state, "sent");
    let stored = format!("{row:?}");
    assert!(!stored.contains("ra+"));
    assert!(!stored.contains(HOP));
}

#[tokio::test(flavor = "current_thread")]
async fn allowlist_denies_a_disallowed_counterpart_before_write() {
    let (mut fixture, transport, provider) = opened(&allowlist_yaml(5)).await;
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let sent = send_allowed(&mut mail).await;
    drop(mail);
    transport.seed_reply_thread("gth-1", inbound(STRANGER));
    let quota_before = quota_used(&fixture.store);
    let operations_before = fixture.store.list_operations().expect("ops").len();
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let denied = mail
        .reply_thread(reply_request(&sent.thread_id, "reply-deny"))
        .await
        .expect_err("disallowed counterpart");
    drop(mail);
    assert_eq!(denied.code, ErrorCode::PolicyDenied);
    assert_eq!(
        denied.message,
        "deny_allowlist: recipient is not allowlisted"
    );
    assert!(!denied.message.contains(HOP));
    assert!(!denied.message.contains("ra+"));
    assert_no_hop(&policy_payload(&denied));
    assert_no_hop(&denied.to_agent_value());
    assert_eq!(transport.replies(), 0);
    assert_eq!(transport.sends(), 1);
    assert_eq!(provider.binds(), 1);
    assert_eq!(quota_used(&fixture.store), quota_before);
    assert!(fixture
        .store
        .get_operation("reply-deny")
        .expect("lookup")
        .is_none());
    assert_eq!(
        fixture.store.list_operations().expect("ops").len(),
        operations_before
    );
}

#[tokio::test(flavor = "current_thread")]
async fn outbound_latest_uses_the_stored_hops_counterpart() {
    let (mut fixture, transport, provider) = opened(&allowlist_yaml(5)).await;
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let sent = send_allowed(&mut mail).await;
    drop(mail);
    transport.seed_reply_thread("gth-1", outbound_latest());
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let replied = mail
        .reply_thread(reply_request(&sent.thread_id, "reply-outbound"))
        .await
        .expect("stored hop counterpart");
    drop(mail);
    assert_eq!(transport.replies(), 1);
    assert_eq!(transport.last_reply_to().as_deref(), Some(HOP));
    assert_no_hop(&replied.to_value());
    let row = fixture
        .store
        .get_operation("reply-outbound")
        .expect("row")
        .expect("stored");
    assert_eq!(row.state, "sent");
    assert!(!format!("{row:?}").contains(HOP));
    assert!(!format!("{row:?}").contains("ra+"));
}

#[tokio::test(flavor = "current_thread")]
async fn replay_of_a_denied_reply_stays_denied() {
    let (mut fixture, transport, provider) = opened(&allowlist_yaml(5)).await;
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let sent = send_allowed(&mut mail).await;
    drop(mail);
    transport.seed_reply_thread("gth-1", inbound(STRANGER));
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let first = mail
        .reply_thread(reply_request(&sent.thread_id, "reply-replay"))
        .await
        .expect_err("first denial");
    drop(mail);
    let quota_after = quota_used(&fixture.store);
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let again = mail
        .reply_thread(reply_request(&sent.thread_id, "reply-replay"))
        .await
        .expect_err("replay stays denied");
    drop(mail);
    assert_eq!(again.code, first.code);
    assert_eq!(again.message, first.message);
    assert_eq!(
        again.message,
        "deny_allowlist: recipient is not allowlisted"
    );
    assert_no_hop(&policy_payload(&again));
    assert_eq!(transport.replies(), 0);
    assert_eq!(quota_used(&fixture.store), quota_after);
    assert!(fixture
        .store
        .get_operation("reply-replay")
        .expect("lookup")
        .is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn delivery_uses_the_address_that_passed_authorization() {
    let (mut fixture, transport, provider) = opened(&allowlist_yaml(5)).await;
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let sent = send_allowed(&mut mail).await;
    drop(mail);
    transport.seed_reply_thread("gth-1", inbound(ALLOWED));
    *transport.reply_sender_swap.lock().expect("swap") = Some(STRANGER.to_string());
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    mail.reply_thread(reply_request(&sent.thread_id, "reply-pinned"))
        .await
        .expect("pinned reply");
    drop(mail);
    assert_eq!(transport.replies(), 1);
    assert_eq!(transport.last_reply_to().as_deref(), Some(ALLOWED));
}

#[tokio::test(flavor = "current_thread")]
async fn unmapped_reverse_alias_is_denied_before_write() {
    let (mut fixture, transport, provider) = opened(&allowlist_yaml(5)).await;
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let sent = send_allowed(&mut mail).await;
    drop(mail);
    let unmapped = "ra+other@simplelogin.co";
    transport.seed_reply_thread("gth-1", inbound(unmapped));
    let quota_before = quota_used(&fixture.store);
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let denied = mail
        .reply_thread(reply_request(&sent.thread_id, "reply-unmapped"))
        .await
        .expect_err("unmapped hop");
    drop(mail);
    assert_eq!(denied.code, ErrorCode::PolicyDenied);
    assert_eq!(denied.message, "deny_allowlist: recipient is not permitted");
    assert!(!denied.message.contains("ra+"));
    assert!(!denied.message.contains("simplelogin"));
    assert_no_hop(&denied.to_agent_value());
    assert_eq!(transport.replies(), 0);
    assert_eq!(quota_used(&fixture.store), quota_before);
    assert!(fixture
        .store
        .get_operation("reply-unmapped")
        .expect("lookup")
        .is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn reused_case_pairs_the_hop_with_the_bound_recipient() {
    let both = allowlist_yaml(5).replace(
        "      - vendor@example.com",
        "      - vendor@example.com\n      - other@example.com",
    );
    let (mut fixture, transport, provider) = opened(&both).await;
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let first = send_allowed(&mut mail).await;
    let second = mail
        .send_mail(SendRequest {
            request_id: "send-2".to_string(),
            identity: "paper".to_string(),
            recipient: "other@example.com".to_string(),
            subject: Some("Hello".to_string()),
            body: Some("Body".to_string()),
            case_id: Some(first.case_id.clone()),
        })
        .await
        .expect("second send");
    drop(mail);
    let hops = fixture
        .store
        .reply_hops("gth-2", Some(&first.case_id))
        .expect("hops");
    assert_eq!(hops.len(), 1);
    assert_eq!(hops[0].recipient.as_deref(), Some("other@example.com"));
    assert_eq!(hops[0].reverse_alias.expose(), HOP);
    transport.seed_reply_thread("gth-2", outbound_latest());
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    mail.reply_thread(reply_request(&second.thread_id, "reply-reused"))
        .await
        .expect("paired counterpart");
    drop(mail);
    let row = fixture
        .store
        .get_operation("reply-reused")
        .expect("row")
        .expect("stored");
    assert_eq!(row.recipient.as_deref(), Some("other@example.com"));
    assert!(!format!("{row:?}").contains(HOP));
}

#[tokio::test(flavor = "current_thread")]
async fn a_null_case_recipient_is_paired_with_the_bound_hop() {
    let (mut fixture, transport, provider) = opened(&allowlist_yaml(5)).await;
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let sent = send_allowed(&mut mail).await;
    transport.seed_reply_thread("gth-1", inbound(HOP));
    let created = mail
        .reply_thread(reply_request(&sent.thread_id, "reply-null-case"))
        .await
        .expect("reply creates a case");
    assert_ne!(created.case_id, sent.case_id);
    mail.send_mail(SendRequest {
        request_id: "send-on-null".to_string(),
        identity: "paper".to_string(),
        recipient: ALLOWED.to_string(),
        subject: Some("Hello".to_string()),
        body: Some("Body".to_string()),
        case_id: Some(created.case_id.clone()),
    })
    .await
    .expect("send on the null-recipient case");
    drop(mail);
    let hops = fixture
        .store
        .reply_hops("gth-2", Some(&created.case_id))
        .expect("hops");
    assert_eq!(hops.len(), 1);
    assert_eq!(hops[0].recipient.as_deref(), Some(ALLOWED));
    assert_eq!(hops[0].reverse_alias.expose(), HOP);
}

#[tokio::test(flavor = "current_thread")]
async fn resubmit_fails_closed_when_the_hop_was_rebound() {
    let both = allowlist_yaml(5).replace(
        "      - vendor@example.com",
        "      - vendor@example.com\n      - other@example.com",
    );
    let (mut fixture, transport, provider) = opened(&both).await;
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let first = send_allowed(&mut mail).await;
    transport.seed_reply_thread("gth-1", outbound_latest());
    transport
        .ambiguous_replies
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let ambiguous = mail
        .reply_thread(ReplyRequest {
            request_id: "reply-recover".to_string(),
            thread_id: first.thread_id.clone(),
            identity: Some("paper".to_string()),
            body: Some("Thanks".to_string()),
            case_id: Some(first.case_id.clone()),
        })
        .await
        .expect_err("ambiguous reply");
    assert_eq!(ambiguous.code, ErrorCode::ReconcileRequired);
    mail.send_mail(SendRequest {
        request_id: "send-rebind".to_string(),
        identity: "paper".to_string(),
        recipient: "other@example.com".to_string(),
        subject: Some("Hello".to_string()),
        body: Some("Body".to_string()),
        case_id: Some(first.case_id.clone()),
    })
    .await
    .expect("rebind");
    drop(mail);
    let denied = resubmit(
        &mut fixture.store,
        &fixture.workspace,
        &transport,
        Some(&provider),
        "reply-recover",
        "planner",
        "retry",
    )
    .await
    .expect_err("rebound hop");
    assert_eq!(denied.code, ErrorCode::PolicyDenied);
    assert_eq!(
        denied.message,
        "deny_allowlist: recipient is not allowlisted"
    );
    assert!(!denied.message.contains(HOP));
    assert_eq!(transport.replies(), 0);
    let row = fixture
        .store
        .get_operation("reply-recover")
        .expect("row")
        .expect("stored");
    assert_eq!(row.state, "reconcile_required");
    assert_eq!(row.recipient.as_deref(), Some(ALLOWED));
}
