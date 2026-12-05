//! request_id equivalence and one outcome for each stored outbox state.

#[path = "common/mod.rs"]
mod support;

use aliaster_core::{assert_agent_payload, AliasterError, ErrorCode, TransportAddressFilter};
use aliaster_engine::{MailService, ReplyRequest, SendRequest};
use support::{
    identities_yaml, open_workspace, operation, quota_used, verify_open, FakeProvider,
    FakeTransport,
};

fn send_request(
    request_id: &str,
    identity: &str,
    subject: Option<&str>,
    body: Option<&str>,
) -> SendRequest {
    SendRequest {
        request_id: request_id.to_string(),
        identity: identity.to_string(),
        recipient: "  vendor@example.com  ".to_string(),
        subject: subject.map(str::to_string),
        body: body.map(str::to_string),
        case_id: None,
    }
}

async fn disable_paper(fixture: &mut support::WorkspaceFixture) {
    fixture
        .store
        .immediate(|tx| {
            tx.upsert_identity_state("idn:paper", "DISABLED", 2, None)?;
            tx.record_identity_event(
                "idn:paper",
                "lifecycle_transition",
                Some("ACTIVE"),
                Some("DISABLED"),
                "operator",
                Some("fixture disable"),
            )
        })
        .expect("disable");
    verify_open(fixture).await;
}

fn filter() -> TransportAddressFilter {
    TransportAddressFilter::new(None::<String>, None::<[u8; 32]>, ["paper@example.edu"])
}

fn assert_no_stored_echo(err: &AliasterError, needle: &str) {
    assert!(!err.message.contains(needle), "{}", err.message);
    let agent = err.to_agent_value().to_string();
    assert!(!agent.contains(needle), "{agent}");
}

#[tokio::test(flavor = "current_thread")]
async fn omitted_case_id_matches_stored_case_and_explicit_case_conflicts() {
    let mut fixture = open_workspace(&identities_yaml("ACTIVE", 20, false));
    verify_open(&mut fixture).await;
    let transport = FakeTransport::new();
    let provider = FakeProvider::new();
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let first = mail
        .send_mail(send_request("case-1", "paper", Some("Hello"), Some("Body")))
        .await
        .expect("send");
    let replay = mail
        .send_mail(SendRequest {
            case_id: Some("   ".to_string()),
            ..send_request("case-1", "paper", Some("Hello"), Some("Body"))
        })
        .await
        .expect("omitted case");
    assert_eq!(replay, first);
    assert_eq!(transport.sends(), 1);
    let second = mail
        .send_mail(send_request("case-2", "paper", Some("Hello"), Some("Body")))
        .await
        .expect("second send");
    assert_ne!(second.case_id, first.case_id);
    assert!(second.case_id.starts_with("case_"));
    let conflict = mail
        .send_mail(SendRequest {
            case_id: Some("case_other".to_string()),
            ..send_request("case-1", "paper", Some("Hello"), Some("Body"))
        })
        .await
        .expect_err("different case");
    assert_eq!(conflict.code, ErrorCode::RequestIdConflict);
    assert_no_stored_echo(&conflict, &first.case_id);
    assert_eq!(transport.sends(), 2);
    assert_agent_payload(&first.to_value(), &filter()).expect("payload");
}

#[tokio::test(flavor = "current_thread")]
async fn omitted_reply_identity_matches_and_alias_matches_logical_name() {
    let mut fixture = open_workspace(&identities_yaml("ACTIVE", 20, false));
    verify_open(&mut fixture).await;
    let transport = FakeTransport::new();
    let provider = FakeProvider::new();
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let sent = mail
        .send_mail(send_request(
            "alias-1",
            "paper@example.edu",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect("send by alias");
    let replay = mail
        .send_mail(send_request(
            "alias-1",
            "paper",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect("logical name");
    assert_eq!(replay, sent);
    assert_eq!(transport.sends(), 1);
    assert_eq!(provider.binds(), 1);

    let replied = mail
        .reply_thread(ReplyRequest {
            request_id: "reply-omit".to_string(),
            thread_id: sent.thread_id.clone(),
            identity: None,
            body: Some("Thanks".to_string()),
            case_id: None,
        })
        .await
        .expect("omitted identity");
    let again = mail
        .reply_thread(ReplyRequest {
            request_id: "reply-omit".to_string(),
            thread_id: sent.thread_id.clone(),
            identity: Some("paper@example.edu".to_string()),
            body: Some("Thanks".to_string()),
            case_id: Some(replied.case_id.clone()),
        })
        .await
        .expect("alias replay");
    assert_eq!(again, replied);
    assert_eq!(transport.replies(), 1);
    assert_eq!(provider.binds(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn local_thread_ref_resolves_and_unknown_ref_conflicts() {
    let mut fixture = open_workspace(&identities_yaml("ACTIVE", 20, false));
    verify_open(&mut fixture).await;
    let transport = FakeTransport::new();
    let provider = FakeProvider::new();
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let sent = mail
        .send_mail(send_request(
            "thread-1",
            "paper",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect("send");
    let missing = mail
        .reply_thread(ReplyRequest {
            request_id: "reply-missing".to_string(),
            thread_id: "tid_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            identity: Some("paper".to_string()),
            body: Some("Thanks".to_string()),
            case_id: None,
        })
        .await
        .expect_err("first unknown ref");
    assert_eq!(missing.code, ErrorCode::MailRefNotFound);

    let replied = mail
        .reply_thread(ReplyRequest {
            request_id: "reply-known".to_string(),
            thread_id: sent.thread_id.clone(),
            identity: Some("paper".to_string()),
            body: Some("Thanks".to_string()),
            case_id: None,
        })
        .await
        .expect("known ref");
    let conflict = mail
        .reply_thread(ReplyRequest {
            request_id: "reply-known".to_string(),
            thread_id: "tid_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            identity: Some("paper".to_string()),
            body: Some("Thanks".to_string()),
            case_id: None,
        })
        .await
        .expect_err("unknown ref on existing request");
    assert_eq!(conflict.code, ErrorCode::RequestIdConflict);
    assert_no_stored_echo(&conflict, "Thanks");
    assert_eq!(replied.thread_id, sent.thread_id);
    assert_eq!(transport.replies(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn raw_whitespace_subject_and_body_are_exact() {
    let mut fixture = open_workspace(&identities_yaml("ACTIVE", 20, false));
    verify_open(&mut fixture).await;
    let transport = FakeTransport::new();
    let provider = FakeProvider::new();
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let subject = "  Hello\n";
    let body = " line \n NEEDLE-BODY-XYZ";
    let sent = mail
        .send_mail(send_request("space-1", "paper", Some(subject), Some(body)))
        .await
        .expect("send");
    let replay = mail
        .send_mail(send_request("space-1", "paper", Some(subject), Some(body)))
        .await
        .expect("exact replay");
    assert_eq!(replay, sent);
    assert_eq!(transport.sends(), 1);
    let conflict = mail
        .send_mail(send_request(
            "space-1",
            "paper",
            Some("Hello"),
            Some(body.trim()),
        ))
        .await
        .expect_err("trimmed content");
    assert_eq!(conflict.code, ErrorCode::RequestIdConflict);
    assert_eq!(
        conflict.message,
        "request_id was already used with different content"
    );
    assert_no_stored_echo(&conflict, "NEEDLE-BODY-XYZ");
    assert_no_stored_echo(&conflict, "vendor@example.com");
    assert_eq!(transport.sends(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn every_stored_state_has_the_documented_replay() {
    let mut fixture = open_workspace(&identities_yaml("ACTIVE", 20, false));
    verify_open(&mut fixture).await;
    let transport = FakeTransport::new();
    let provider = FakeProvider::new();

    let mut sent = operation("state-sent", "sent", "send_mail");
    sent.service_message_id = Some("mid_0123456789abcdef0123456789abcdef".to_string());
    sent.service_thread_id = Some("tid_0123456789abcdef0123456789abcdef".to_string());
    fixture.store.insert_operation(&sent).expect("sent");

    let mut preparing = operation("state-preparing", "preparing", "send_mail");
    preparing.subject = Some("Hello".to_string());
    fixture
        .store
        .insert_operation(&preparing)
        .expect("preparing");
    fixture
        .store
        .insert_operation(&operation("state-sending", "sending", "send_mail"))
        .expect("sending");
    fixture
        .store
        .insert_operation(&operation("state-pending", "pending", "send_mail"))
        .expect("pending");
    fixture
        .store
        .insert_operation(&operation(
            "state-reconcile",
            "reconcile_required",
            "send_mail",
        ))
        .expect("reconcile");

    let mut denied = operation("state-denied", "failed", "send_mail");
    denied.error_code = Some("policy_denied".to_string());
    denied.error_class = Some("SendPolicyDenied".to_string());
    denied.policy_decision = Some(
        r#"{"allowed":false,"code":"deny_allowlist","reason":"recipient is not permitted"}"#
            .to_string(),
    );
    fixture.store.insert_operation(&denied).expect("denied");

    let mut other = operation("state-failed", "failed", "send_mail");
    other.error_code = Some("stale_preparing".to_string());
    other.error_class = Some("OutboxRecovery".to_string());
    fixture.store.insert_operation(&other).expect("failed");

    let quota_before = quota_used(&fixture.store);
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");

    let cached = mail
        .send_mail(send_request(
            "state-sent",
            "paper",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect("sent replay");
    assert_eq!(cached.message_id, "mid_0123456789abcdef0123456789abcdef");
    assert_eq!(cached.thread_id, "tid_0123456789abcdef0123456789abcdef");
    assert_agent_payload(&cached.to_value(), &filter()).expect("cached payload");

    let preparing_err = mail
        .send_mail(send_request(
            "state-preparing",
            "paper",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect_err("preparing");
    assert_eq!(preparing_err.code, ErrorCode::InFlight);
    let sending_err = mail
        .send_mail(send_request(
            "state-sending",
            "paper",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect_err("sending");
    assert_eq!(sending_err.code, ErrorCode::InFlight);

    let pending = mail
        .send_mail(send_request(
            "state-pending",
            "paper",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect("pending claim");
    assert!(pending.message_id.starts_with("mid_"));
    assert_eq!(transport.sends(), 1);

    let reconcile = mail
        .send_mail(send_request(
            "state-reconcile",
            "paper",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect_err("reconcile");
    assert_eq!(reconcile.code, ErrorCode::ReconcileRequired);
    assert_eq!(transport.sends(), 1);

    let policy = mail
        .send_mail(send_request(
            "state-denied",
            "paper",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect_err("policy");
    assert_eq!(policy.code, ErrorCode::PolicyDenied);
    assert_eq!(policy.message, "deny_allowlist: recipient is not permitted");

    let failed = mail
        .send_mail(send_request(
            "state-failed",
            "paper",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect_err("failed");
    assert_eq!(failed.code, ErrorCode::InvalidOperationState);
    assert!(failed.message.contains("failed → sending"));
    assert_eq!(transport.sends(), 1);
    drop(mail);
    assert_eq!(quota_used(&fixture.store), quota_before);
}

#[tokio::test(flavor = "current_thread")]
async fn pending_identity_disabled_after_insert_fails_without_a_send() {
    let mut fixture = open_workspace(&identities_yaml("ACTIVE", 20, true));
    verify_open(&mut fixture).await;
    fixture
        .store
        .insert_operation(&operation("pending-off", "pending", "send_mail"))
        .expect("pending");
    disable_paper(&mut fixture).await;
    let transport = FakeTransport::new();
    let provider = FakeProvider::new();
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let err = mail
        .send_mail(send_request(
            "pending-off",
            "paper",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect_err("unusable");
    assert_eq!(err.code, ErrorCode::IdentityUnusable);
    assert_eq!(transport.sends(), 0);
    drop(mail);
    let row = fixture
        .store
        .get_operation("pending-off")
        .expect("row")
        .expect("present");
    assert_eq!(row.state, "failed");
    assert_eq!(row.error_code.as_deref(), Some("identity_unusable"));
}

#[tokio::test(flavor = "current_thread")]
async fn sent_replay_survives_a_later_disabled_identity() {
    let mut fixture = open_workspace(&identities_yaml("ACTIVE", 20, true));
    verify_open(&mut fixture).await;
    let transport = FakeTransport::new();
    let provider = FakeProvider::new();
    let sent = {
        let mut mail = MailService::new(
            &mut fixture.store,
            &fixture.workspace,
            "planner",
            &transport,
            Some(&provider),
        )
        .expect("mail");
        mail.send_mail(send_request(
            "still-sent",
            "paper",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect("send")
    };
    disable_paper(&mut fixture).await;
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let replay = mail
        .send_mail(send_request(
            "still-sent",
            "paper",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect("replay");
    assert_eq!(replay, sent);
    assert_eq!(transport.sends(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn unknown_identity_and_other_agent_or_kind_conflict() {
    let mut fixture = open_workspace(&identities_yaml("ACTIVE", 20, false));
    verify_open(&mut fixture).await;
    let transport = FakeTransport::new();
    let provider = FakeProvider::new();
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    mail.send_mail(send_request("who-1", "paper", Some("Hello"), Some("Body")))
        .await
        .expect("send");
    let unknown = mail
        .send_mail(send_request(
            "who-1",
            "not-a-real-identity",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect_err("unknown identity");
    assert_eq!(unknown.code, ErrorCode::RequestIdConflict);
    assert_ne!(unknown.code, ErrorCode::IdentityNotFound);
    drop(mail);

    let mut other = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "other-agent",
        &transport,
        Some(&provider),
    )
    .expect("other");
    let agent = other
        .send_mail(send_request("who-1", "paper", Some("Hello"), Some("Body")))
        .await
        .expect_err("agent");
    assert_eq!(agent.code, ErrorCode::RequestIdConflict);
    let kind = other
        .reply_thread(ReplyRequest {
            request_id: "who-1".to_string(),
            thread_id: "tid_0123456789abcdef0123456789abcdef".to_string(),
            identity: Some("paper".to_string()),
            body: Some("Body".to_string()),
            case_id: None,
        })
        .await
        .expect_err("kind");
    assert_eq!(kind.code, ErrorCode::RequestIdConflict);
    assert_eq!(transport.sends(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn request_id_is_required_and_checked_before_trim() {
    let mut fixture = open_workspace(&identities_yaml("ACTIVE", 20, false));
    verify_open(&mut fixture).await;
    let transport = FakeTransport::new();
    let provider = FakeProvider::new();
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let blank = mail
        .send_mail(send_request("   ", "paper", Some("Hello"), Some("Body")))
        .await
        .expect_err("blank");
    assert_eq!(blank.code, ErrorCode::RequestIdRequired);
    let long = "x".repeat(129);
    let too_long = mail
        .send_mail(send_request(&long, "paper", Some("Hello"), Some("Body")))
        .await
        .expect_err("long");
    assert_eq!(too_long.code, ErrorCode::InvalidArguments);
    let padded = format!("  {}  ", "padded-id");
    let sent = mail
        .send_mail(send_request(&padded, "paper", Some("Hello"), Some("Body")))
        .await
        .expect("padded");
    let replay = mail
        .send_mail(send_request(
            "padded-id",
            "paper",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect("trimmed id");
    assert_eq!(replay, sent);
    assert_eq!(transport.sends(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn closed_gate_refuses_before_a_provider_call() {
    let mut fixture = open_workspace(&identities_yaml("ACTIVE", 20, false));
    let transport = FakeTransport::new();
    let provider = FakeProvider::new();
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let err = mail
        .send_mail(send_request(
            "closed-1",
            "paper",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect_err("closed");
    assert_eq!(err.code, ErrorCode::TemplateGateClosed);
    assert_eq!(transport.sends(), 0);
    assert_eq!(provider.binds(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn policy_denial_is_committed_and_quota_is_not_replayed() {
    let mut fixture = open_workspace(&identities_yaml("ACTIVE", 1, false));
    verify_open(&mut fixture).await;
    let transport = FakeTransport::new();
    let provider = FakeProvider::new();
    let first = {
        let mut mail = MailService::new(
            &mut fixture.store,
            &fixture.workspace,
            "planner",
            &transport,
            Some(&provider),
        )
        .expect("mail");
        mail.send_mail(send_request(
            "quota-1",
            "paper",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect("first")
    };
    assert_eq!(quota_used(&fixture.store), 1);
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let denied = mail
        .send_mail(send_request(
            "quota-2",
            "paper",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect_err("quota");
    assert_eq!(denied.code, ErrorCode::PolicyDenied);
    assert!(denied.message.contains("deny_quota"));
    drop(mail);
    let row = fixture
        .store
        .get_operation("quota-2")
        .expect("row")
        .expect("stored");
    assert_eq!(row.state, "failed");
    assert_eq!(row.error_code.as_deref(), Some("policy_denied"));
    assert_eq!(quota_used(&fixture.store), 1);
    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let replay = mail
        .send_mail(send_request(
            "quota-1",
            "paper",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect("replay does not consume");
    assert_eq!(replay, first);
    assert_eq!(transport.sends(), 1);
    let again = mail
        .send_mail(send_request(
            "quota-2",
            "paper",
            Some("Hello"),
            Some("Body"),
        ))
        .await
        .expect_err("replay denial");
    assert_eq!(again.code, ErrorCode::PolicyDenied);
    drop(mail);
    assert_eq!(quota_used(&fixture.store), 1);
}
