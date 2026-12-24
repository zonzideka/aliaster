//! 2026-11-25 Paper deadlock: drifted config and final_verification false.

#[path = "common/mod.rs"]
mod support;

use aliaster_core::AliasterError;
use aliaster_engine::{
    legacy_operator_command, AcceptingProbe, GateState, LegacyOperatorCommand, PolicyPatch,
    WorkspaceProbe, WorkspaceVerifier,
};
use async_trait::async_trait;
use support::{identities_yaml, open_workspace, verify_open};

struct RewritingProbe {
    root: std::path::PathBuf,
}

#[async_trait]
impl WorkspaceProbe for RewritingProbe {
    async fn probe(
        &self,
        _document: &aliaster_core::IdentitiesDocument,
    ) -> Result<(), AliasterError> {
        let path = self.root.join("identities.yaml");
        let text = std::fs::read_to_string(&path).expect("yaml");
        std::fs::write(
            path,
            text.replace("paper@example.edu", "shifted@example.edu"),
        )
        .expect("rewrite");
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn paper_policy_set_without_health_proof_then_verify_opens_in_one_pass() {
    let mut fixture = open_workspace(&identities_yaml("CREATED", 5, false));
    fixture
        .store
        .set_meta("verified_digest", "drifted-workspace-digest")
        .expect("digest");
    fixture
        .store
        .set_meta("verified_binding_digest", "drifted-binding")
        .expect("binding");
    fixture
        .store
        .set_meta("verified_credential_digest", "drifted-credential")
        .expect("credential");
    let state_path = fixture.root.join(".aliaster").join("state.json");
    std::fs::create_dir_all(state_path.parent().expect("parent")).expect("dir");
    std::fs::write(&state_path, "{\n  \"final_verification\": false\n}\n").expect("state");

    assert_eq!(
        WorkspaceVerifier::state(&fixture.store, &fixture.workspace).expect("gate"),
        GateState::StaleDrift
    );

    let probe = AcceptingProbe::new();
    let after_policy = WorkspaceVerifier::policy_set(
        &mut fixture.store,
        &fixture.workspace,
        "operator",
        &PolicyPatch {
            daily_quota: Some(9),
            ..PolicyPatch::default()
        },
    )
    .expect("policy set");
    assert_eq!(after_policy, GateState::StaleDrift);
    assert_eq!(probe.calls(), 0);
    assert_eq!(
        std::fs::read_to_string(&state_path).expect("state remains"),
        "{\n  \"final_verification\": false\n}\n"
    );
    let document = aliaster_core::parse_identities_yaml(
        &std::fs::read_to_string(fixture.root.join("identities.yaml")).expect("yaml"),
    )
    .expect("parse");
    assert_eq!(document.policy.default_daily_quota, 9);
    assert!(document
        .identities
        .iter()
        .any(|identity| identity.name == "paper"
            && identity.state == aliaster_core::IdentityState::Created));

    let opened = WorkspaceVerifier::verify(
        &mut fixture.store,
        &fixture.workspace,
        "operator",
        &probe,
        false,
    )
    .await
    .expect("verify");
    assert_eq!(opened, GateState::VerifiedOpen);
    assert_eq!(probe.calls(), 1);
    assert_eq!(
        WorkspaceVerifier::state(&fixture.store, &fixture.workspace).expect("gate"),
        GateState::VerifiedOpen
    );
    let states = fixture.store.list_identity_states().expect("states");
    assert!(states
        .iter()
        .any(|row| row.identity_id == "idn:paper" && row.state == "ACTIVE"));
    assert!(std::fs::read_to_string(&state_path)
        .expect("state")
        .contains("\"final_verification\": false"));
    let registration: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(fixture.root.join(".aliaster").join("cursor-mcp.json"))
            .expect("cursor registration"),
    )
    .expect("json");
    let server = &registration["mcpServers"]["aliaster-bot"];
    assert_eq!(server["command"], "aliaster-mcp");
    assert_eq!(server["args"], serde_json::json!([]));
    assert_eq!(server["disabled"], false);
    assert!(server["env"]["ALIASTER_CONFIG"]
        .as_str()
        .unwrap_or("")
        .ends_with("identities.yaml"));
    assert!(server["env"]["ALIASTER_CASES"]
        .as_str()
        .unwrap_or("")
        .ends_with("cases.db"));

    let again = WorkspaceVerifier::verify(
        &mut fixture.store,
        &fixture.workspace,
        "operator",
        &probe,
        false,
    )
    .await
    .expect("second verify");
    assert_eq!(again, GateState::VerifiedOpen);
    assert_eq!(probe.calls(), 2);
}

#[test]
fn legacy_operator_names_alias_verify_and_policy_set() {
    for name in [
        "template finalize",
        "template preflight",
        "template activate-identity",
        "template reprove-binding",
        "finalize",
        "preflight",
        "activate-identity",
        "reprove-binding",
        "verify",
    ] {
        assert_eq!(
            legacy_operator_command(name),
            Some(LegacyOperatorCommand::Verify),
            "{name}"
        );
    }
    for name in [
        "template edit-policy",
        "edit-policy",
        "policy set",
        "policy edit",
    ] {
        assert_eq!(
            legacy_operator_command(name),
            Some(LegacyOperatorCommand::PolicySet),
            "{name}"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn verify_rejects_an_identities_file_that_changes_during_the_probe() {
    let mut fixture = open_workspace(&identities_yaml("CREATED", 5, false));
    let probe = RewritingProbe {
        root: fixture.root.clone(),
    };
    let err = WorkspaceVerifier::verify(
        &mut fixture.store,
        &fixture.workspace,
        "operator",
        &probe,
        false,
    )
    .await
    .expect_err("changed file");
    assert!(err.message.contains("changed during verify"));
    assert_ne!(
        WorkspaceVerifier::state(&fixture.store, &fixture.workspace).expect("gate"),
        GateState::VerifiedOpen
    );
    assert!(fixture
        .store
        .meta("verified_digest")
        .expect("meta")
        .is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn policy_set_keeps_provisioning_and_lifecycle() {
    let yaml = format!(
        "{}\n  provisioning:\n    enabled: true\n    agents:\n      - planner\n    mailbox: personal-gmail\n    alias_domain: example.edu\n  lifecycle:\n    rotation:\n      new_identity_on_rotate: true\n      link_history: true\n",
        identities_yaml("ACTIVE", 5, false).trim_end()
    );
    let mut fixture = open_workspace(&yaml);
    WorkspaceVerifier::policy_set(
        &mut fixture.store,
        &fixture.workspace,
        "operator",
        &PolicyPatch {
            daily_quota: Some(9),
            ..PolicyPatch::default()
        },
    )
    .expect("policy set");
    let document = aliaster_core::parse_identities_yaml(
        &std::fs::read_to_string(fixture.root.join("identities.yaml")).expect("yaml"),
    )
    .expect("parse");
    assert_eq!(document.policy.default_daily_quota, 9);
    assert!(document.policy.provisioning.enabled);
    assert!(document.policy.provisioning.agents.contains("planner"));
    assert_eq!(
        document.policy.provisioning.mailbox.as_deref(),
        Some("personal-gmail")
    );
    assert_eq!(
        document.policy.provisioning.alias_domain.as_deref(),
        Some("example.edu")
    );
    assert!(document.policy.lifecycle.rotation.new_identity_on_rotate);
    assert!(document.policy.lifecycle.rotation.link_history);
}

#[tokio::test(flavor = "current_thread")]
async fn verify_keeps_persisted_version_and_rotation_link() {
    let mut fixture = open_workspace(&identities_yaml("CREATED", 5, true));
    verify_open(&mut fixture).await;
    let first = fixture
        .store
        .list_identity_states()
        .expect("states")
        .into_iter()
        .find(|row| row.identity_id == "idn:paper")
        .expect("paper");
    assert_eq!(first.version, 2);
    fixture
        .store
        .immediate(|tx| tx.upsert_identity_state("idn:paper", "ACTIVE", 2, Some("idn:notes")))
        .expect("link");
    verify_open(&mut fixture).await;
    let second = fixture
        .store
        .list_identity_states()
        .expect("states")
        .into_iter()
        .find(|row| row.identity_id == "idn:paper")
        .expect("paper");
    assert_eq!(second.version, 2);
    assert_eq!(second.linked_identity_id.as_deref(), Some("idn:notes"));
    assert_eq!(second.state, "ACTIVE");
}

#[tokio::test(flavor = "current_thread")]
async fn verify_preserves_an_existing_cursor_mcp_registration() {
    let mut fixture = open_workspace(&identities_yaml("ACTIVE", 5, false));
    let path = fixture.root.join(".aliaster").join("cursor-mcp.json");
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(
        &path,
        "{\n  \"mcpServers\": {\n    \"aliaster-bot\": {\n      \"command\": \"/opt/aliaster-mcp\",\n      \"args\": [\"serve\"],\n      \"env\": {\"ALIASTER_CONFIG\": \"/work/identities.yaml\", \"ALIASTER_AGENT\": \"planner\"},\n      \"disabled\": true\n    },\n    \"other\": {\"command\": \"keep-me\"}\n  }\n}\n",
    )
    .expect("registration");
    verify_open(&mut fixture).await;
    let document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
    let server = &document["mcpServers"]["aliaster-bot"];
    assert_eq!(server["command"], "/opt/aliaster-mcp");
    assert_eq!(server["args"][0], "serve");
    assert_eq!(server["env"]["ALIASTER_AGENT"], "planner");
    assert_eq!(server["disabled"], false);
    assert_eq!(document["mcpServers"]["other"]["command"], "keep-me");
}
