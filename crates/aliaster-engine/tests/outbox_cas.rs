//! Overlapping reconcile and resubmit share one attempt counter.

#[path = "common/mod.rs"]
mod support;

use aliaster_core::{ErrorCode, ProviderReceipt};
use aliaster_engine::{
    abandon, begin_reconcile, finish_reconcile, parse_older_than, reconcile, recover_stale,
    resubmit, DEFAULT_LEASE,
};
use support::{
    identities_yaml, open_workspace, operation, verify_open, FakeProvider, FakeTransport,
};

#[tokio::test(flavor = "current_thread")]
async fn overlapping_reconcile_and_resubmit_cannot_reuse_one_miss() {
    let mut fixture = open_workspace(&identities_yaml("ACTIVE", 20, false));
    verify_open(&mut fixture).await;
    fixture
        .store
        .insert_operation(&operation("cas-1", "reconcile_required", "send_mail"))
        .expect("seed");
    let transport = FakeTransport::new();
    let provider = FakeProvider::new();

    let miss = reconcile(&mut fixture.store, "cas-1", &transport, "operator")
        .await
        .expect("miss");
    assert!(!miss.found);
    assert_eq!(miss.state, "reconcile_required");
    assert_eq!(transport.sends(), 0);

    let snapshot = begin_reconcile(&mut fixture.store, "cas-1").expect("snapshot");
    assert_eq!(snapshot.attempt, 0);

    let sent = resubmit(
        &mut fixture.store,
        &fixture.workspace,
        &transport,
        Some(&provider),
        "cas-1",
        "operator",
        "marker was not found",
    )
    .await
    .expect("resubmit");
    assert!(sent.message_id.starts_with("mid_"));
    assert!(sent.thread_id.starts_with("tid_"));
    assert!(!sent.message_id.contains("gmsg-"));
    assert!(!sent.thread_id.contains("gth-"));
    assert_eq!(transport.sends(), 1);
    assert_eq!(provider.binds(), 1);

    let stale = finish_reconcile(&mut fixture.store, &snapshot, &transport, "operator")
        .await
        .expect_err("stale finish");
    assert_eq!(stale.code, ErrorCode::OutboxAttemptChanged);

    let second = resubmit(
        &mut fixture.store,
        &fixture.workspace,
        &transport,
        Some(&provider),
        "cas-1",
        "operator",
        "again",
    )
    .await
    .expect_err("second resubmit");
    assert_eq!(second.code, ErrorCode::OutboxState);
    assert_eq!(transport.sends(), 1);
    assert_eq!(provider.binds(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn recover_stale_respects_the_fifteen_minute_lease() {
    let mut fixture = open_workspace(&identities_yaml("ACTIVE", 20, false));
    verify_open(&mut fixture).await;
    fixture
        .store
        .insert_operation(&operation("prep-1", "preparing", "send_mail"))
        .expect("preparing");
    fixture
        .store
        .insert_operation(&operation("send-1", "sending", "send_mail"))
        .expect("sending");

    let active = recover_stale(
        &mut fixture.store,
        "prep-1",
        "operator",
        "too soon",
        DEFAULT_LEASE,
        0,
    )
    .expect_err("lease");
    assert_eq!(active.code, ErrorCode::OutboxLeaseActive);
    assert_eq!(
        fixture
            .store
            .get_operation("prep-1")
            .expect("row")
            .expect("present")
            .state,
        "preparing"
    );

    let short = parse_older_than("30s").expect_err("30s");
    assert_eq!(short.code, ErrorCode::OutboxLeaseTooShort);
    assert!(parse_older_than("15m").expect("15m") == DEFAULT_LEASE);
    assert!(parse_older_than("60s").is_ok());
    assert!(parse_older_than("1h").is_ok());

    let failed = recover_stale(
        &mut fixture.store,
        "prep-1",
        "operator",
        "preparing never submitted",
        DEFAULT_LEASE,
        i64::MAX,
    )
    .expect("recover preparing");
    assert_eq!(failed.state, "failed");
    assert_eq!(failed.error_code.as_deref(), Some("stale_preparing"));

    let reconcile_row = recover_stale(
        &mut fixture.store,
        "send-1",
        "operator",
        "sending may have left the provider",
        DEFAULT_LEASE,
        i64::MAX,
    )
    .expect("recover sending");
    assert_eq!(reconcile_row.state, "reconcile_required");
    assert_eq!(reconcile_row.error_code.as_deref(), Some("stale_sending"));

    let abandoned = abandon(&mut fixture.store, "send-1", "operator", "stop").expect("abandon");
    assert_eq!(abandoned.state, "failed");
    assert_eq!(abandoned.error_code.as_deref(), Some("operator_abandoned"));
}

#[tokio::test(flavor = "current_thread")]
async fn reconcile_hit_completes_without_another_send() {
    let mut fixture = open_workspace(&identities_yaml("ACTIVE", 20, false));
    verify_open(&mut fixture).await;
    fixture
        .store
        .insert_operation(&operation("hit-1", "reconcile_required", "send_mail"))
        .expect("seed");
    let transport = FakeTransport::new();
    *transport.find_hit.lock().expect("hit") = Some(ProviderReceipt {
        provider_message_id: "gmsg-found".to_string(),
        provider_thread_id: "gth-found".to_string(),
    });
    let provider = FakeProvider::new();
    let outcome = reconcile(&mut fixture.store, "hit-1", &transport, "operator")
        .await
        .expect("hit");
    assert!(outcome.found);
    assert_eq!(outcome.state, "sent");
    let message = outcome.result_message_id.expect("message");
    let thread = outcome.result_thread_id.expect("thread");
    assert!(message.starts_with("mid_"));
    assert!(thread.starts_with("tid_"));
    assert!(!message.contains("gmsg-"));
    assert!(!thread.contains("gth-"));
    assert_eq!(transport.sends(), 0);
    assert_eq!(provider.binds(), 0);
}
