//! Doctor stays offline unless the caller supplies a probe.

#[path = "common/mod.rs"]
mod support;

use aliaster_engine::{run_doctor, CheckStatus, DoctorOptions, GateState};
use aliaster_secrets::DECLARATION_FILENAME;
use support::{backdate, identities_yaml, open_workspace, operation, verify_open, FakeTransport};

#[tokio::test(flavor = "current_thread")]
async fn doctor_warns_on_a_closed_gate_and_ignores_final_verification() {
    let mut fixture = open_workspace(&identities_yaml("ACTIVE", 5, false));
    let state_path = fixture.root.join(".aliaster").join("state.json");
    std::fs::create_dir_all(state_path.parent().expect("parent")).expect("dir");
    std::fs::write(&state_path, "{\"final_verification\": false}\n").expect("state");
    fixture
        .store
        .insert_operation(&operation("stale-row", "preparing", "send_mail"))
        .expect("preparing");
    backdate(&fixture.root.join("cases.db"), "stale-row");

    let probe = aliaster_engine::AcceptingProbe::new();
    let report = run_doctor(
        &fixture.store,
        &fixture.workspace,
        DoctorOptions {
            live: false,
            strict_shadows: false,
            shadow_paths: &[],
            probe: Some(&probe),
            workspace_in_use: false,
            live_probe_writes_state: false,
        },
    )
    .await
    .expect("doctor");
    assert!(report.ok);
    assert_eq!(report.gate, GateState::Unverified);
    assert_eq!(probe.calls(), 0);
    assert!(report
        .checks
        .iter()
        .any(|check| { check.name == "workspace_gate" && check.status == CheckStatus::Warn }));
    assert!(report
        .checks
        .iter()
        .any(|check| { check.name == "stale_outbox" && check.status == CheckStatus::Warn }));
    assert!(report.checks.iter().any(|check| {
        check.name == "legacy_final_verification"
            && check.status == CheckStatus::Warn
            && check.detail.contains("not a gate precondition")
    }));
    assert!(report
        .checks
        .iter()
        .all(|check| check.status != CheckStatus::Fail));

    let declaration = fixture.root.join(DECLARATION_FILENAME);
    std::fs::write(&declaration, "{\"backend\":\"memory\"}\n").expect("declaration");
    let mut perms = std::fs::metadata(&declaration).expect("meta").permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o644);
    std::fs::set_permissions(&declaration, perms).expect("mode");
    let loose = run_doctor(
        &fixture.store,
        &fixture.workspace,
        DoctorOptions {
            live: false,
            strict_shadows: true,
            shadow_paths: &[fixture.root.join("stale-aliaster")],
            probe: None,
            workspace_in_use: false,
            live_probe_writes_state: false,
        },
    )
    .await
    .expect("doctor");
    assert!(!loose.ok);
    assert!(loose.checks.iter().any(|check| {
        check.name == "secret_declaration"
            && check.status == CheckStatus::Fail
            && check.detail.contains("0600")
    }));
    assert!(loose.checks.iter().any(|check| {
        check.name == "shadow_binary"
            && check.status == CheckStatus::Fail
            && check.detail.contains("aliaster mcp install")
    }));

    verify_open(&mut fixture).await;
    let transport = FakeTransport::new();
    assert_eq!(transport.sends(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn doctor_skips_a_state_writing_live_probe_while_the_workspace_is_in_use() {
    let fixture = open_workspace(&identities_yaml("ACTIVE", 5, false));
    let probe = aliaster_engine::AcceptingProbe::new();
    let skipped = run_doctor(
        &fixture.store,
        &fixture.workspace,
        DoctorOptions {
            live: true,
            strict_shadows: false,
            shadow_paths: &[],
            probe: Some(&probe),
            workspace_in_use: true,
            live_probe_writes_state: true,
        },
    )
    .await
    .expect("doctor");
    assert!(skipped.ok);
    assert_eq!(probe.calls(), 0);
    assert!(skipped.checks.iter().any(|check| {
        check.name == "workspace_lock"
            && check.status == CheckStatus::Warn
            && check
                .detail
                .contains("workspace is in use by another process")
    }));
    assert!(skipped.checks.iter().any(|check| {
        check.name == "live_probe"
            && check.status == CheckStatus::Warn
            && check.detail.contains("would write state")
    }));

    let ran = run_doctor(
        &fixture.store,
        &fixture.workspace,
        DoctorOptions {
            live: true,
            strict_shadows: false,
            shadow_paths: &[],
            probe: Some(&probe),
            workspace_in_use: true,
            live_probe_writes_state: false,
        },
    )
    .await
    .expect("doctor");
    assert_eq!(probe.calls(), 1);
    assert!(ran
        .checks
        .iter()
        .any(|check| { check.name == "live_probe" && check.status == CheckStatus::Pass }));
}
