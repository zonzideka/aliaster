//! Golden policy outcomes against the frozen Python `e2ae143` parser.
//!
//! `identities.example.yaml` is read here as an explicit fixture. The library
//! has no path that opens it.

use aliaster_core::{
    parse_identities_yaml, parse_policy_yaml, RecipientMode, IDENTITIES_SCHEMA_VERSION,
};
use std::path::PathBuf;

fn example_yaml() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../identities.example.yaml");
    std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

#[test]
fn example_yaml_matches_python_and_is_not_a_library_fallback() {
    let source = std::fs::read_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")).unwrap();
    for entry in source {
        let entry = entry.unwrap();
        let text = std::fs::read_to_string(entry.path()).unwrap_or_default();
        assert!(
            !text.contains("identities.example.yaml"),
            "{} must not name the example template",
            entry.path().display()
        );
    }

    let document = parse_identities_yaml(&example_yaml()).expect("example yaml is valid");
    assert_eq!(document.schema_version, IDENTITIES_SCHEMA_VERSION);
    assert_eq!(document.identities.len(), 1);
    let cursor = &document.identities[0];
    assert_eq!(cursor.name, "cursor");
    assert_eq!(cursor.public_alias, "x@example.com");
    assert_eq!(cursor.mailbox_selector, "personal-gmail");
    assert_eq!(cursor.id.as_str(), "idn:cursor");
    assert!(cursor.state.is_usable());
    assert_eq!(cursor.send_mode.as_str(), "allow");
    let mailbox = document.mailboxes.get("personal-gmail").unwrap();
    assert_eq!(mailbox.provider, "gmail");
    assert_eq!(mailbox.account.as_deref(), Some("personal-primary"));

    let policy = &document.policy;
    assert!(policy.configured);
    assert_eq!(policy.timezone, "UTC");
    assert_eq!(policy.recipient_mode, RecipientMode::Allowlist);
    assert!(!policy.allow_all_confirmed);
    assert_eq!(policy.default_daily_quota, 20);
    assert!(policy.recipient_allowed("support@cursor.com"));
    assert!(policy.recipient_allowed("Support@Cursor.COM"));
    assert!(policy.recipient_allowed("help@mail.cursor.com"));
    assert!(!policy.recipient_allowed("someone@gmail.com"));
    let grants = policy.grants_for("Grok-Bot");
    assert!(grants.contains("READ") && grants.contains("REPLY") && grants.contains("SEND"));
    assert_eq!(
        policy.fingerprint,
        "637041689e5635affff979f582424051d51e924b179b239b292d6319ad0f8296"
    );
}

struct Expect {
    name: &'static str,
    yaml: &'static str,
    accept: bool,
}

/// The 15 accept/reject fixtures from the Python recipient-policy corpus
/// (`tests/test_recipient_policy.py`), which is where those YAML cases live.
/// `tests/test_policy.py` itself covers the SimpleLogin domain allowlist and
/// is exercised by `domain_policy` unit tests.
fn policy_fixtures() -> Vec<Expect> {
    vec![
        Expect {
            name: "legacy-empty-allowlist",
            accept: true,
            yaml: "timezone: UTC\ngrants:\n  grok-bot: [SEND]\nallowlist:\n  recipients: []\n  domains: []\ndaily_quota:\n  default: 5\n",
        },
        Expect {
            name: "legacy-nonempty-allowlist",
            accept: true,
            yaml: "timezone: UTC\ngrants:\n  grok-bot: [SEND]\nallowlist:\n  domains: [cursor.com]\ndaily_quota:\n  default: 5\n",
        },
        Expect {
            name: "missing-recipient-section",
            accept: true,
            yaml: "timezone: UTC\ngrants:\n  grok-bot: [SEND]\ndaily_quota:\n  default: 1\n",
        },
        Expect {
            name: "wildcard-mode",
            accept: false,
            yaml: "timezone: UTC\ngrants:\n  grok-bot: [SEND]\nnew_send_recipients:\n  mode: \"*\"\n  allow_all_confirmed: true\n",
        },
        Expect {
            name: "missing-mode",
            accept: false,
            yaml: "timezone: UTC\ngrants:\n  grok-bot: [SEND]\nnew_send_recipients:\n  allow_all_confirmed: true\n",
        },
        Expect {
            name: "allow-all-unconfirmed",
            accept: false,
            yaml: "timezone: UTC\ngrants:\n  grok-bot: [SEND]\nnew_send_recipients:\n  mode: allow-all\n  allow_all_confirmed: false\n",
        },
        Expect {
            name: "empty-allowlist-mode",
            accept: false,
            yaml: "timezone: UTC\ngrants:\n  grok-bot: [SEND]\nnew_send_recipients:\n  mode: allowlist\n  recipients: []\n  domains: []\n",
        },
        Expect {
            name: "empty-denylist-mode",
            accept: false,
            yaml: "timezone: UTC\ngrants:\n  grok-bot: [SEND]\nnew_send_recipients:\n  mode: denylist\n  recipients: []\n  domains: []\n",
        },
        Expect {
            name: "allow-all-with-entries",
            accept: false,
            yaml: "timezone: UTC\ngrants:\n  grok-bot: [SEND]\nnew_send_recipients:\n  mode: allow-all\n  allow_all_confirmed: true\n  domains: [cursor.com]\n",
        },
        Expect {
            name: "mismatched-legacy-allowlist",
            accept: false,
            yaml: "timezone: UTC\ngrants:\n  grok-bot: [SEND]\nallowlist:\n  domains: [other.com]\nnew_send_recipients:\n  mode: allowlist\n  domains: [cursor.com]\n  allow_all_confirmed: false\n",
        },
        Expect {
            name: "invalid-recipient-email",
            accept: false,
            yaml: "timezone: UTC\ngrants:\n  grok-bot: [SEND]\nnew_send_recipients:\n  mode: allowlist\n  recipients: [not-an-email]\n  allow_all_confirmed: false\n",
        },
        Expect {
            name: "deny-new-send",
            accept: true,
            yaml: "timezone: UTC\ngrants:\n  grok-bot: [READ, REPLY, SEND]\nnew_send_recipients:\n  mode: deny-new-send\n  recipients: []\n  domains: []\n  allow_all_confirmed: false\ndaily_quota:\n  default: 10\n",
        },
        Expect {
            name: "allow-all",
            accept: true,
            yaml: "timezone: UTC\ngrants:\n  grok-bot: [READ, REPLY, SEND]\nnew_send_recipients:\n  mode: allow-all\n  recipients: []\n  domains: []\n  allow_all_confirmed: true\ndaily_quota:\n  default: 10\n",
        },
        Expect {
            name: "allowlist",
            accept: true,
            yaml: "timezone: UTC\ngrants:\n  grok-bot: [READ, REPLY, SEND]\nnew_send_recipients:\n  mode: allowlist\n  recipients: [partner@openai.com]\n  domains: [cursor.com]\n  allow_all_confirmed: false\ndaily_quota:\n  default: 10\n",
        },
        Expect {
            name: "denylist",
            accept: true,
            yaml: "timezone: UTC\ngrants:\n  grok-bot: [READ, REPLY, SEND]\nnew_send_recipients:\n  mode: denylist\n  recipients: []\n  domains: [evil.com]\n  allow_all_confirmed: false\ndaily_quota:\n  default: 10\n",
        },
    ]
}

#[test]
fn fifteen_policy_fixtures_match_python_accept_reject() {
    let fixtures = policy_fixtures();
    assert_eq!(fixtures.len(), 15);
    for fixture in fixtures {
        let parsed = parse_policy_yaml(fixture.yaml);
        assert_eq!(
            parsed.is_ok(),
            fixture.accept,
            "{} expected accept={} got {:?}",
            fixture.name,
            fixture.accept,
            parsed.as_ref().err().map(|err| err.to_string())
        );
        if fixture.accept {
            let policy = parsed.unwrap();
            match fixture.name {
                "legacy-empty-allowlist" => {
                    assert_eq!(policy.recipient_mode, RecipientMode::DenyNewSend);
                    assert!(!policy.recipient_allowed("support@cursor.com"));
                    assert_eq!(policy.default_daily_quota, 5);
                }
                "legacy-nonempty-allowlist" => {
                    assert_eq!(policy.recipient_mode, RecipientMode::Allowlist);
                    assert!(policy.recipient_allowed("a@cursor.com"));
                    assert!(!policy.recipient_allowed("a@evil.com"));
                }
                "missing-recipient-section" => {
                    assert_eq!(policy.recipient_mode, RecipientMode::DenyNewSend);
                    assert_eq!(policy.default_daily_quota, 1);
                }
                "deny-new-send" => {
                    assert_eq!(policy.recipient_mode, RecipientMode::DenyNewSend);
                    assert!(!policy.recipient_allowed("support@cursor.com"));
                    assert!(policy.grants_for("grok-bot").contains("REPLY"));
                }
                "allow-all" => {
                    assert_eq!(policy.recipient_mode, RecipientMode::AllowAll);
                    assert!(policy.allow_all_confirmed);
                    assert!(policy.recipient_allowed("support@cursor.com"));
                    assert!(policy.recipient_allowed("a@evil.com"));
                    assert!(!policy.recipient_allowed("not-an-email"));
                }
                "allowlist" => {
                    assert!(policy.recipient_allowed("partner@openai.com"));
                    assert!(policy.recipient_allowed("a@cursor.com"));
                    assert!(!policy.recipient_allowed("a@evil.com"));
                }
                "denylist" => {
                    assert_eq!(policy.recipient_mode, RecipientMode::Denylist);
                    assert!(!policy.recipient_allowed("a@evil.com"));
                    assert!(!policy.recipient_allowed("user@mail.evil.com"));
                    assert!(policy.recipient_allowed("support@cursor.com"));
                }
                other => panic!("unexpected accepted fixture {other}"),
            }
        }
    }
}

#[test]
fn extra_python_policy_rejections() {
    let rejected = [
        (
            "api_key",
            "timezone: UTC\ngrants:\n  grok-bot: [SEND]\napi_key: not-a-real-key\nallowlist:\n  domains: [cursor.com]\ndaily_quota:\n  default: 1\n",
        ),
        (
            "non-negative",
            "timezone: UTC\ngrants:\n  grok-bot: [SEND]\nallowlist:\n  domains: [cursor.com]\ndaily_quota:\n  default: -3\n",
        ),
        (
            "UTC",
            "timezone: Asia/Shanghai\ngrants:\n  grok-bot: [SEND]\nallowlist:\n  domains: [cursor.com]\ndaily_quota:\n  default: 1\n",
        ),
        (
            "identity_discovery",
            "timezone: UTC\nidentity_discovery:\n  enabled: true\n",
        ),
        (
            "deny-new-send rejects",
            "timezone: UTC\ngrants:\n  grok-bot: [SEND]\nnew_send_recipients:\n  mode: deny-new-send\n  domains: [cursor.com]\n  allow_all_confirmed: false\n",
        ),
    ];
    for (needle, yaml) in rejected {
        let err = parse_policy_yaml(yaml).expect_err(needle);
        assert!(err.to_string().contains(needle), "{needle} not in {}", err);
        let agent = err.to_agent_value();
        assert_eq!(agent["message"], "identity configuration is not usable");
        assert!(!agent.to_string().contains("not-a-real-key"));
        assert!(!agent.to_string().contains("Asia/Shanghai"));
    }
}

#[test]
fn schema_version_fail_closed() {
    let base = "identities:\n  cursor:\n    alias: x@example.edu\n    mailbox: personal-gmail\nmailboxes:\n  personal-gmail:\n    provider: gmail\n    account: personal-primary\n";
    let current = parse_identities_yaml(base).unwrap();
    assert_eq!(current.schema_version, 1);
    assert!(!current.policy.configured);
    let explicit = parse_identities_yaml(&format!("schema_version: 1\n{base}")).unwrap();
    assert_eq!(explicit.schema_version, 1);
    assert!(parse_identities_yaml(&format!("schema_version: 2\n{base}"))
        .unwrap_err()
        .to_string()
        .contains("newer"));
    assert!(parse_identities_yaml(&format!("schema_version: true\n{base}")).is_err());
    assert!(parse_identities_yaml(&format!("schema_version: \"1\"\n{base}")).is_err());
}
