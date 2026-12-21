//! Attempt-versioned outbox CAS.

#[path = "common/mod.rs"]
mod support;

use aliaster_store::{CaseStore, NewOperation, OpenOptions, StartupPurpose};
use support::sample_build;

#[test]
fn lost_cas_returns_none_and_invalid_transition_is_rejected() {
    let mut store = fresh();
    store
        .insert_operation(&operation("req-1", "pending"))
        .expect("insert");
    let claimed = store
        .claim_operation("req-1", "pending", "preparing")
        .expect("claim");
    assert_eq!(claimed.as_deref(), Some("preparing"));
    let lost = store
        .claim_operation("req-1", "pending", "preparing")
        .expect("lost cas");
    assert_eq!(lost, None);
    assert_eq!(
        store.operation_state("req-1").expect("state").as_deref(),
        Some("preparing")
    );

    store
        .insert_operation(&operation("req-2", "pending"))
        .expect("insert");
    let err = store
        .claim_operation("req-2", "pending", "sent")
        .expect_err("invalid");
    assert_eq!(err.code.as_str(), "invalid_operation_state");
}

#[test]
fn unfound_is_attempt_versioned_and_a_miss_cannot_be_consumed_twice() {
    let mut store = fresh();
    store
        .insert_operation(&operation("req-3", "reconcile_required"))
        .expect("insert");
    store
        .record_unfound("req-3", 0, "planner")
        .expect("unfound");
    store
        .record_case_event(
            "case-early",
            "outbox_resubmit",
            "planner",
            Some("request_id=req-3\nmanual"),
        )
        .expect("resubmit audit");
    let err = store
        .record_unfound("req-3", 0, "planner")
        .expect_err("stale");
    assert_eq!(err.code.as_str(), "outbox_attempt_changed");
    assert_eq!(
        store
            .attempt_version("case-early", "req-3")
            .expect("attempt"),
        1
    );

    store
        .insert_operation(&operation("req-4", "reconcile_required"))
        .expect("insert");
    store
        .record_unfound("req-4", 0, "planner")
        .expect("unfound");
    store
        .consume_unfound_and_claim("req-4", "planner", "retry")
        .expect("consume");
    assert_eq!(
        store.operation_state("req-4").expect("state").as_deref(),
        Some("sending")
    );
    let err = store
        .consume_unfound_and_claim("req-4", "planner", "retry")
        .expect_err("second consume");
    assert_eq!(err.code.as_str(), "outbox_state");

    store
        .transition_operation("req-4", "reconcile_required")
        .expect("back to reconcile");
    let err = store
        .consume_unfound_and_claim("req-4", "planner", "retry")
        .expect_err("attempt bumped");
    assert_eq!(err.code.as_str(), "outbox_reconcile_required");
}

fn fresh() -> CaseStore {
    let dir = tempfile::tempdir().expect("tempdir");
    CaseStore::open(OpenOptions::new(dir.keep(), sample_build()).purpose(StartupPurpose::Verify))
        .expect("open")
}

fn operation(request_id: &str, state: &str) -> NewOperation {
    NewOperation {
        request_id: request_id.to_string(),
        case_id: "case-early".to_string(),
        kind: "send_mail".to_string(),
        state: state.to_string(),
        agent: "planner".to_string(),
        outbound_message_id: format!("out-{request_id}"),
        identity: None,
        identity_id: None,
        mailbox: None,
        mailbox_account: None,
        recipient: None,
        source_thread_id: None,
        subject: None,
        body: None,
        provider_message_id: None,
        provider_thread_id: None,
        service_message_id: None,
        service_thread_id: None,
        policy_decision: None,
        error_code: None,
        error_class: None,
    }
}
