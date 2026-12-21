//! CLI contract parity with `tests/test_mail_cli.py` and the stdio checks in
//! `tests/test_mcp.py`. No test opens a vendor socket.

use serde_json::Value;
use std::fs;
use std::io::Write;
use std::os::linux::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const KEY: &str = "fixture-simplelogin-key-not-real";

fn bin() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_aliaster"));
    command
        .env_remove("ALIASTER_CONFIG")
        .env_remove("ALIASTER_CASES")
        .env_remove("ALIASTER_AGENT")
        .env_remove("ALIASTER_GMAIL_FAKE")
        .env_remove("SIMPLELOGIN_API_KEY")
        .env_remove("SIMPLELOGIN_API_KEY_FILE")
        .env_remove("GMAIL_OAUTH_TOKEN_PATH")
        .env_remove("GMAIL_OAUTH_REFRESH_CACHE_PATH")
        .env_remove("ALIASTER_MCP_HTTP_TOKEN")
        .env_remove("ALIASTER_MCP_HTTP_TOKEN_FILE");
    command
}

fn run(cwd: Option<&Path>, args: &[&str], stdin: Option<&str>, env: &[(&str, &str)]) -> Output {
    let mut command = bin();
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    command.args(args);
    for (key, value) in env {
        command.env(key, value);
    }
    if stdin.is_some() {
        command.stdin(Stdio::piped());
    }
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    if let Some(stdin) = stdin {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
    }
    child.wait_with_output().expect("wait")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn allow_all() -> &'static str {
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
    mode: allow-all
    allow_all_confirmed: true
  daily_quota:
    default: 20
"
}

fn allowlist() -> &'static str {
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
      - vendor@example.com
  daily_quota:
    default: 20
"
}

fn no_policy() -> &'static str {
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
"
}

fn workspace(yaml: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(root.join("identities.yaml"), yaml).unwrap();
    (dir, root)
}

fn fake_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("ALIASTER_GMAIL_FAKE", "1"),
        ("ALIASTER_AGENT", "planner"),
        ("SIMPLELOGIN_API_KEY", KEY),
    ]
}

fn verify(root: &Path) {
    let output = run(
        Some(root),
        &[
            "verify",
            "--workspace",
            root.to_str().unwrap(),
            "--actor",
            "operator",
        ],
        None,
        &fake_env(),
    );
    assert_eq!(text(&output.stderr), "", "{}", text(&output.stderr));
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stdout));
    assert!(
        text(&output.stdout).contains("VERIFIED_OPEN"),
        "{}",
        text(&output.stdout)
    );
}

#[test]
fn version_line_matches_the_m0_shape() {
    let output = run(None, &["--version"], None, &[]);
    assert_eq!(output.status.code(), Some(0));
    let line = text(&output.stdout);
    assert!(line.starts_with("aliaster 1.0.0-dev ("), "{line}");
    assert!(line.contains("compat=v1"));
    assert!(line.contains("schema=v3"));
}

#[test]
fn mail_tools_is_offline_and_lists_dotted_names() {
    let output = run(None, &["mail", "tools"], None, &[]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let tools: serde_json::Value = serde_json::from_str(&text(&output.stdout)).unwrap();
    let names: Vec<_> = tools
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "mail.send_mail",
            "mail.reply_thread",
            "mail.search_mail",
            "mail.get_thread"
        ]
    );
}

#[test]
fn bad_mail_input_exits_2_without_echoing_the_secret() {
    let secret = "private-secret-value";
    for (name, raw) in [
        ("mail.search_mail", "not json"),
        ("mail.search_mail", "null"),
        ("mail.search_mail", "[]"),
        ("mail.search_mail", "{\"query\":\"x\",\"agent\":\"admin\"}"),
        ("mail.search_mail", "{\"query\":\"x\",\"policy\":\"allow\"}"),
        (
            "mail.search_mail",
            "{\"query\":\"x\",\"mailbox\":\"other\"}",
        ),
        ("mail.search_mail", "{\"query\":\"x\",\"max_results\":true}"),
        (
            "mail.search_mail",
            "{\"query\":\"x\",\"private-secret-value\":\"hidden\"}",
        ),
        ("contact.create", "{}"),
    ] {
        let output = run(None, &["mail", "call", name], Some(raw), &[]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{name} {}",
            text(&output.stdout)
        );
        let body: serde_json::Value = serde_json::from_str(&text(&output.stdout)).unwrap();
        assert_eq!(body["error"], "invalid_arguments");
        assert!(!text(&output.stdout).contains(secret));
        assert!(!text(&output.stderr).contains(secret));
        assert_eq!(text(&output.stderr), "");
    }
    let huge = "x".repeat(1_000_001);
    let output = run(
        None,
        &["mail", "call", "mail.search_mail"],
        Some(&huge),
        &[],
    );
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(text(&output.stderr), "");
}

#[test]
fn send_and_reply_require_request_id_before_runtime() {
    let missing = run(
        None,
        &["mail", "call", "mail.send_mail"],
        Some(r#"{"identity":"paper","recipient":"support@cursor.com"}"#),
        &[],
    );
    assert_eq!(missing.status.code(), Some(2));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&text(&missing.stdout)).unwrap()["error"],
        "request_id_required"
    );
    let blank = run(
        None,
        &["mail", "call", "mail.reply_thread"],
        Some(r#"{"thread_id":"tid_123","request_id":"  "}"#),
        &[],
    );
    assert_eq!(blank.status.code(), Some(2));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&text(&blank.stdout)).unwrap()["error"],
        "request_id_required"
    );
    assert_eq!(text(&missing.stderr), "");
    assert_eq!(text(&blank.stderr), "");
}

#[test]
fn missing_runtime_is_a_fixed_message_without_the_word_private() {
    let empty = tempfile::tempdir().unwrap();
    let output = run(
        Some(empty.path()),
        &["mail", "call", "mail.search_mail"],
        Some(r#"{"query":""}"#),
        &[("ALIASTER_AGENT", "planner")],
    );
    assert_eq!(output.status.code(), Some(2), "{}", text(&output.stderr));
    let body: serde_json::Value = serde_json::from_str(&text(&output.stdout)).unwrap();
    assert_eq!(body["error"], "runtime_unavailable");
    assert!(!text(&output.stdout).contains("private"));
    assert!(!text(&output.stderr).contains("private"));
    assert_eq!(text(&output.stderr), "");
}

#[test]
fn fake_round_trip_retries_one_send_and_closed_gate_exits_2() {
    let (_keep, root) = workspace(allow_all());
    let env = fake_env();
    let closed = run(
        Some(&root),
        &["mail", "call", "mail.send_mail"],
        Some(
            r#"{"identity":"paper","recipient":"support@cursor.com","subject":"ticket","body":"hello","request_id":"cli-send-1"}"#,
        ),
        &env,
    );
    assert_eq!(
        closed.status.code(),
        Some(2),
        "{} {}",
        text(&closed.stdout),
        text(&closed.stderr)
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&text(&closed.stdout)).unwrap()["error"],
        "template_gate_closed"
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&text(&closed.stdout)).unwrap()["message"],
        "The template workspace gate is closed."
    );

    verify(&root);
    let send = run(
        Some(&root),
        &["mail", "call", "mail.send_mail"],
        Some(
            r#"{"identity":"paper","recipient":"support@cursor.com","subject":"ticket","body":"hello","request_id":"cli-send-1"}"#,
        ),
        &env,
    );
    assert_eq!(
        send.status.code(),
        Some(0),
        "{}\n{}",
        text(&send.stdout),
        text(&send.stderr)
    );
    let first: serde_json::Value = serde_json::from_str(&text(&send.stdout)).unwrap();
    assert!(first["message_id"].as_str().unwrap().starts_with("mid_"));
    assert!(!text(&send.stdout).contains("simplelogin"));
    assert!(!text(&send.stdout).contains(KEY));
    let again = run(
        Some(&root),
        &["mail", "call", "mail.send_mail"],
        Some(
            r#"{"identity":"paper","recipient":"support@cursor.com","subject":"ticket","body":"hello","request_id":"cli-send-1"}"#,
        ),
        &env,
    );
    assert_eq!(again.status.code(), Some(0), "{}", text(&again.stderr));
    assert_eq!(text(&again.stdout), text(&send.stdout));
    let mailbox: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(root.join(".aliaster/fake-mailbox.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(mailbox["sends"], 1);
}

#[test]
fn policy_deny_exits_1_and_does_not_send() {
    let (_keep, root) = workspace(allowlist());
    verify(&root);
    let output = run(
        Some(&root),
        &["mail", "call", "mail.send_mail"],
        Some(
            r#"{"identity":"paper","recipient":"stranger@evil.example","subject":"nope","body":"no","request_id":"deny-1"}"#,
        ),
        &fake_env(),
    );
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}\n{}",
        text(&output.stdout),
        text(&output.stderr)
    );
    let body: serde_json::Value = serde_json::from_str(&text(&output.stdout)).unwrap();
    assert_eq!(body["error"], "policy_denied");
    assert_eq!(body["policy_code"], "deny_allowlist");
    let mailbox = root.join(".aliaster/fake-mailbox.json");
    if mailbox.exists() {
        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(mailbox).unwrap()).unwrap();
        assert_eq!(parsed["sends"], 0);
    }
}

#[test]
fn stdio_reports_aliaster_and_dotted_tools_only_when_open() {
    let (_keep, root) = workspace(allow_all());
    let env = fake_env();
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        "\n",
    );
    let closed = run(
        Some(&root),
        &["mcp", "stdio", "--workspace", root.to_str().unwrap()],
        Some(input),
        &env,
    );
    assert_eq!(closed.status.code(), Some(0), "{}", text(&closed.stderr));
    let lines: Vec<serde_json::Value> = text(&closed.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 2, "{}", text(&closed.stdout));
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "aliaster");
    assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 0);

    verify(&root);
    let open = run(
        Some(&root),
        &["mcp", "stdio", "--workspace", root.to_str().unwrap()],
        Some(input),
        &env,
    );
    assert_eq!(open.status.code(), Some(0), "{}", text(&open.stderr));
    let lines: Vec<serde_json::Value> = text(&open.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 2, "{}", text(&open.stdout));
    let names: Vec<_> = lines[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "mail.send_mail",
            "mail.reply_thread",
            "mail.search_mail",
            "mail.get_thread"
        ]
    );
}

#[test]
fn mcp_startup_fails_closed_with_the_python_messages() {
    let empty = tempfile::tempdir().unwrap();
    let missing = run(
        Some(empty.path()),
        &[
            "mcp",
            "stdio",
            "--workspace",
            empty.path().to_str().unwrap(),
        ],
        Some("{}\n"),
        &[
            ("ALIASTER_GMAIL_FAKE", "1"),
            ("ALIASTER_AGENT", "planner"),
            ("SIMPLELOGIN_API_KEY", KEY),
        ],
    );
    assert_eq!(missing.status.code(), Some(2));
    assert_eq!(text(&missing.stdout), "");
    assert!(text(&missing.stderr).contains("never loaded automatically"));
    assert!(text(&missing.stderr).contains("identities.example.yaml"));

    let (_keep, root) = workspace(no_policy());
    let policy = run(
        Some(&root),
        &["mcp", "stdio", "--workspace", root.to_str().unwrap()],
        Some("{}\n"),
        &[
            ("ALIASTER_GMAIL_FAKE", "1"),
            ("ALIASTER_AGENT", "planner"),
            ("SIMPLELOGIN_API_KEY", KEY),
        ],
    );
    assert_eq!(policy.status.code(), Some(2));
    assert!(
        text(&policy.stderr).contains("policy"),
        "{}",
        text(&policy.stderr)
    );

    let (_keep, root) = workspace(allow_all());
    let agent = run(
        Some(&root),
        &["mcp", "stdio", "--workspace", root.to_str().unwrap()],
        Some("{}\n"),
        &[("ALIASTER_GMAIL_FAKE", "1"), ("SIMPLELOGIN_API_KEY", KEY)],
    );
    assert_eq!(agent.status.code(), Some(2));
    assert!(text(&agent.stderr).contains("ALIASTER_AGENT"));

    let live = run(
        Some(&root),
        &["mcp", "stdio", "--workspace", root.to_str().unwrap()],
        Some("{}\n"),
        &[("ALIASTER_AGENT", "planner"), ("SIMPLELOGIN_API_KEY", KEY)],
    );
    assert_eq!(live.status.code(), Some(2));
    assert!(
        text(&live.stderr).contains("live Gmail"),
        "{}",
        text(&live.stderr)
    );

    let claimed = run(
        Some(&root),
        &["mcp", "stdio", "--workspace", root.to_str().unwrap()],
        Some("{}\n"),
        &[("ALIASTER_GMAIL_FAKE", "1"), ("ALIASTER_AGENT", "planner")],
    );
    assert_eq!(claimed.status.code(), Some(2));
    assert!(
        text(&claimed.stderr).contains("claimed by SEND"),
        "{}",
        text(&claimed.stderr)
    );
    assert!(!text(&claimed.stdout).contains(KEY));
}

#[test]
fn mcp_install_is_mode_0600_and_contains_no_secret() {
    let (_keep, root) = workspace(allow_all());
    let target_dir = tempfile::tempdir().unwrap();
    let target = target_dir.path().join("mcp.json");
    let link = target_dir.path().join("aliaster-mcp");
    let output = run(
        Some(&root),
        &[
            "mcp",
            "install",
            "--workspace",
            root.to_str().unwrap(),
            "--target",
            target.to_str().unwrap(),
            "--symlink",
            link.to_str().unwrap(),
            "--agent",
            "planner",
        ],
        None,
        &[("SIMPLELOGIN_API_KEY", KEY), ("ALIASTER_GMAIL_FAKE", "1")],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let mode = fs::metadata(&target).unwrap().st_mode() & 0o777;
    assert_eq!(mode, 0o600);
    let body = fs::read_to_string(&target).unwrap();
    assert!(!body.contains(KEY));
    assert!(body.contains("ALIASTER_CONFIG"));
    assert!(body.contains("ALIASTER_CASES"));
    assert!(body.contains("ALIASTER_AGENT"));
    assert!(!body.contains("SIMPLELOGIN_API_KEY"));
    assert!(!body.contains("GMAIL_OAUTH"));
    assert!(link.symlink_metadata().unwrap().file_type().is_symlink());

    let spoken = Command::new(&link)
        .args(["--workspace", root.to_str().unwrap()])
        .env("ALIASTER_GMAIL_FAKE", "1")
        .env("ALIASTER_AGENT", "planner")
        .env("SIMPLELOGIN_API_KEY", KEY)
        .env_remove("GMAIL_OAUTH_TOKEN_PATH")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut spoken = spoken;
    spoken
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#)
        .unwrap();
    let output = spoken.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let line: serde_json::Value =
        serde_json::from_str(text(&output.stdout).lines().next().unwrap()).unwrap();
    assert_eq!(line["result"]["serverInfo"]["name"], "aliaster");
}

#[test]
fn rollback_without_a_bundle_refuses_and_prints_no_secret() {
    let (_keep, root) = workspace(allow_all());
    verify(&root);
    let output = run(
        Some(&root),
        &["rollback", "--workspace", root.to_str().unwrap()],
        None,
        &fake_env(),
    );
    assert_ne!(output.status.code(), Some(0));
    let combined = format!("{}{}", text(&output.stdout), text(&output.stderr));
    assert!(
        combined.contains("pre-rust backup bundle is missing"),
        "{combined}"
    );
    assert!(!combined.contains(KEY));
}

#[test]
fn secrets_status_does_not_print_the_key() {
    let (_keep, root) = workspace(allow_all());
    let output = run(
        Some(&root),
        &["secrets", "status", "--workspace", root.to_str().unwrap()],
        None,
        &fake_env(),
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let body = text(&output.stdout);
    assert!(body.contains("simplelogin_api_key configured"), "{body}");
    assert!(body.contains("gmail_oauth missing"), "{body}");
    assert!(!body.contains(KEY));
}

#[test]
fn init_writes_identities_and_a_private_declaration() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("fresh");
    let output = run(
        None,
        &[
            "init",
            "--workspace",
            root.to_str().unwrap(),
            "--secret-backend",
            "file",
        ],
        None,
        &[("SIMPLELOGIN_API_KEY", KEY)],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let yaml = fs::read_to_string(root.join("identities.yaml")).unwrap();
    assert!(yaml.contains("state: CREATED"));
    assert!(!yaml.contains(KEY));
    let declaration = root.join(".aliaster-secrets.json");
    assert_eq!(fs::metadata(&declaration).unwrap().st_mode() & 0o777, 0o600);
    let body = fs::read_to_string(&declaration).unwrap();
    assert!(body.contains("\"backend\": \"file\"") || body.contains("\"backend\": \"file\"\n"));
    assert!(!body.contains(KEY));
    assert!(!body.contains("store_id\": \""));
}

#[test]
fn doctor_runs_without_printing_secrets() {
    let (_keep, root) = workspace(allow_all());
    verify(&root);
    let output = run(
        Some(&root),
        &["doctor", "--workspace", root.to_str().unwrap()],
        None,
        &fake_env(),
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}\n{}",
        text(&output.stdout),
        text(&output.stderr)
    );
    let body = format!("{}{}", text(&output.stdout), text(&output.stderr));
    assert!(body.contains("VERIFIED_OPEN") || body.contains("pass"));
    assert!(!body.contains(KEY));
    assert!(!body.contains("paper@example.edu"));
}

#[test]
fn mail_status_uses_the_explicit_binding_and_hides_aliases() {
    let missing = run(None, &["mail", "status"], None, &[]);
    assert_eq!(missing.status.code(), Some(2));
    let body: serde_json::Value = serde_json::from_str(&text(&missing.stdout)).unwrap();
    assert_eq!(body["local_configuration_ready"], false);
    assert_eq!(body["credentials_verified"], false);

    let (_keep, root) = workspace(allow_all());
    verify(&root);
    let config = root.join("identities.yaml");
    let cases = root.join("cases.db");
    let output = run(
        Some(&root),
        &["mail", "status"],
        None,
        &[
            ("ALIASTER_GMAIL_FAKE", "1"),
            ("ALIASTER_CONFIG", config.to_str().unwrap()),
            ("ALIASTER_CASES", cases.to_str().unwrap()),
            ("ALIASTER_AGENT", "planner"),
            ("SIMPLELOGIN_API_KEY", KEY),
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}\n{}",
        text(&output.stdout),
        text(&output.stderr)
    );
    let body = text(&output.stdout);
    assert!(!body.contains("paper@example.edu"));
    assert!(!body.contains(KEY));
    assert!(
        body.contains("\"local_configuration_ready\":true")
            || body.contains("\"local_configuration_ready\": true")
    );
}

#[test]
fn discover_without_a_key_does_not_start() {
    let (_keep, root) = workspace(allow_all());
    let output = run(
        Some(&root),
        &["discover", "--workspace", root.to_str().unwrap()],
        None,
        &[("ALIASTER_GMAIL_FAKE", "1"), ("ALIASTER_AGENT", "planner")],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output.stderr).contains("SIMPLELOGIN_API_KEY"));
    assert!(!text(&output.stdout).contains(KEY));
    assert!(!text(&output.stderr).contains(KEY));
}

#[test]
fn config_file_must_be_named_identities_yaml() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let custom = root.join("custom.yaml");
    fs::write(&custom, allow_all()).unwrap();
    let output = run(
        Some(root),
        &["mcp", "stdio"],
        None,
        &[
            ("ALIASTER_CONFIG", custom.to_str().unwrap()),
            ("ALIASTER_AGENT", "planner"),
            ("ALIASTER_GMAIL_FAKE", "1"),
        ],
    );
    assert_eq!(output.status.code(), Some(2));
    let err = text(&output.stderr);
    assert!(err.contains("identities.yaml"));
    assert!(output.stdout.is_empty());
}

#[test]
fn install_writes_absolute_registration_paths() {
    let parent = tempfile::tempdir().unwrap();
    let root = parent.path().join("demo");
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(root.join("identities.yaml"), allow_all()).unwrap();
    let target = parent.path().join("mcp.json");
    let output = run(
        Some(parent.path()),
        &[
            "mcp",
            "install",
            "--workspace",
            "demo",
            "--target",
            target.to_str().unwrap(),
            "--agent",
            "planner",
        ],
        None,
        &[("ALIASTER_GMAIL_FAKE", "1")],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let body = fs::read_to_string(&target).unwrap();
    let value: Value = serde_json::from_str(&body).unwrap();
    let entry = &value["mcpServers"]["aliaster-bot"];
    let cwd = entry["cwd"].as_str().unwrap();
    let config = entry["env"]["ALIASTER_CONFIG"].as_str().unwrap();
    let cases = entry["env"]["ALIASTER_CASES"].as_str().unwrap();
    assert!(cwd.starts_with('/'));
    assert!(config.starts_with('/'));
    assert!(cases.starts_with('/'));
    assert!(config.ends_with("/demo/identities.yaml"));
    assert!(cases.ends_with("/demo/cases.db"));
    assert!(!body.contains("\"demo/identities.yaml\""));
    assert!(!body.contains("\"cwd\": \"demo\""));
    assert!(!body.contains("\"cwd\":\"demo\""));
}

#[test]
fn local_commands_open_without_a_live_gmail_token() {
    let (_keep, root) = workspace(allow_all());
    let env = [("ALIASTER_AGENT", "planner")];
    let status = run(
        Some(&root),
        &["secrets", "status", "--workspace", root.to_str().unwrap()],
        None,
        &env,
    );
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    let body = text(&status.stdout);
    assert!(body.contains("gmail_oauth"));
    assert!(body.contains("missing"));
    assert!(!body.contains("live Gmail"));
    let doctor = run(
        Some(&root),
        &["doctor", "--workspace", root.to_str().unwrap()],
        None,
        &env,
    );
    assert_eq!(doctor.status.code(), Some(0), "{}", text(&doctor.stderr));
    assert!(!text(&doctor.stderr).contains("live Gmail"));
    let rolled = run(
        Some(&root),
        &["rollback", "--workspace", root.to_str().unwrap()],
        None,
        &env,
    );
    let err = text(&rolled.stderr);
    assert!(err.contains("pre-rust backup bundle is missing"), "{err}");
    assert!(!err.contains("live Gmail"));
    let discovered = run(
        Some(&root),
        &["discover", "--workspace", root.to_str().unwrap()],
        None,
        &env,
    );
    let err = text(&discovered.stderr);
    assert!(err.contains("SIMPLELOGIN_API_KEY"), "{err}");
    assert!(!err.contains("live Gmail"));
}

fn write_mode(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn write_real_credential_files(root: &Path, key_path: &Path, token_path: &Path) {
    let aliaster = root.join(".aliaster");
    fs::create_dir_all(&aliaster).unwrap();
    fs::set_permissions(&aliaster, fs::Permissions::from_mode(0o700)).unwrap();
    let registration = serde_json::json!({
        "enabled": true,
        "credential_files": {
            "SIMPLELOGIN_API_KEY": key_path.display().to_string(),
            "GMAIL_OAUTH_TOKEN_PATH": token_path.display().to_string(),
        }
    });
    fs::write(
        aliaster.join("mcp-registration.json"),
        serde_json::to_string_pretty(&registration).unwrap(),
    )
    .unwrap();
    let state = serde_json::json!({
        "selections": {
            "credential_files": {
                "SIMPLELOGIN_API_KEY_FILE": key_path.display().to_string(),
                "GMAIL_OAUTH_TOKEN_PATH": token_path.display().to_string(),
            }
        }
    });
    fs::write(
        aliaster.join("state.json"),
        serde_json::to_string_pretty(&state).unwrap(),
    )
    .unwrap();
}

fn fake_without_secret() -> Vec<(&'static str, &'static str)> {
    vec![("ALIASTER_GMAIL_FAKE", "1"), ("ALIASTER_AGENT", "planner")]
}

#[test]
fn registration_credential_files_verify_and_stdio_without_env() {
    let (_keep, root) = workspace(allow_all());
    let key = root.join("secrets").join("simplelogin-api-key");
    let token = root.join("secrets").join("gmail-token.json");
    write_mode(&key, KEY.as_bytes());
    write_mode(
        &token,
        br#"{"type":"authorized_user","client_id":"x","client_secret":"y","refresh_token":"z"}"#,
    );
    write_real_credential_files(&root, &key, &token);
    let env = fake_without_secret();
    let verified = run(
        Some(&root),
        &[
            "verify",
            "--workspace",
            root.to_str().unwrap(),
            "--actor",
            "operator",
        ],
        None,
        &env,
    );
    let combined = format!("{}{}", text(&verified.stdout), text(&verified.stderr));
    assert_eq!(verified.status.code(), Some(0), "{combined}");
    assert!(combined.contains("VERIFIED_OPEN"), "{combined}");
    assert!(!combined.contains(KEY));

    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mail.send_mail","arguments":{"identity":"paper","recipient":"support@cursor.com","subject":"from-files","body":"hello","request_id":"cred-files-send"}}}"#,
        "\n",
    );
    let mcp = run(
        Some(&root),
        &["mcp", "stdio", "--workspace", root.to_str().unwrap()],
        Some(input),
        &env,
    );
    let body = format!("{}{}", text(&mcp.stdout), text(&mcp.stderr));
    assert_eq!(mcp.status.code(), Some(0), "{body}");
    assert!(body.contains("mail.send_mail"), "{body}");
    assert!(body.contains("mid_"), "{body}");
    assert!(!body.contains(KEY));
    assert!(!body.contains("refresh_token"));
}

#[test]
fn env_file_overrides_registration_credential_files() {
    let (_keep, root) = workspace(allow_all());
    let missing = root.join("secrets").join("missing.key");
    let present = root.join("secrets").join("present.key");
    write_mode(&present, b"env-file-wins");
    write_real_credential_files(&root, &missing, &root.join("secrets").join("no-token.json"));
    let present_text = present.display().to_string();
    let env = [
        ("ALIASTER_GMAIL_FAKE", "1"),
        ("ALIASTER_AGENT", "planner"),
        ("SIMPLELOGIN_API_KEY_FILE", present_text.as_str()),
    ];
    let verified = run(
        Some(&root),
        &[
            "verify",
            "--workspace",
            root.to_str().unwrap(),
            "--actor",
            "operator",
        ],
        None,
        &env,
    );
    let combined = format!("{}{}", text(&verified.stdout), text(&verified.stderr));
    assert_eq!(verified.status.code(), Some(0), "{combined}");
    assert!(combined.contains("VERIFIED_OPEN"), "{combined}");
    assert!(!combined.contains("env-file-wins"));
}

/// Previously `verify` printed VERIFIED_OPEN while the SEND credential file
/// was unusable, and `mcp stdio` then failed on the first mail call.
#[test]
fn gate_green_but_send_fails() {
    let (_keep, root) = workspace(allow_all());
    let missing = root.join("secrets").join("simplelogin-api-key");
    fs::create_dir_all(missing.parent().unwrap()).unwrap();
    fs::set_permissions(missing.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    write_real_credential_files(
        &root,
        &missing,
        &root.join("secrets").join("gmail-token.json"),
    );
    let env = fake_without_secret();
    let verified = run(
        Some(&root),
        &[
            "verify",
            "--workspace",
            root.to_str().unwrap(),
            "--actor",
            "operator",
        ],
        None,
        &env,
    );
    let verify_text = format!("{}{}", text(&verified.stdout), text(&verified.stderr));
    assert_ne!(verified.status.code(), Some(0), "{verify_text}");
    assert!(!verify_text.contains("VERIFIED_OPEN"), "{verify_text}");
    assert!(verify_text.contains("SIMPLELOGIN_API_KEY"), "{verify_text}");
    assert!(
        verify_text.contains(&missing.display().to_string()),
        "{verify_text}"
    );

    let doctor = run(
        Some(&root),
        &["doctor", "--workspace", root.to_str().unwrap()],
        None,
        &env,
    );
    let doctor_text = format!("{}{}", text(&doctor.stdout), text(&doctor.stderr));
    assert_ne!(doctor.status.code(), Some(0), "{doctor_text}");
    assert!(
        doctor_text.contains("alias_provider_credential"),
        "{doctor_text}"
    );
    assert!(doctor_text.contains("fail"), "{doctor_text}");
    assert!(doctor_text.contains("SIMPLELOGIN_API_KEY"), "{doctor_text}");
    assert!(
        doctor_text.contains(&missing.display().to_string()),
        "{doctor_text}"
    );
    assert!(!doctor_text.contains("VERIFIED_OPEN"), "{doctor_text}");

    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mail.send_mail","arguments":{"identity":"paper","recipient":"support@cursor.com","subject":"closed","body":"no","request_id":"gate-green-send"}}}"#,
        "\n",
    );
    let mcp = run(
        Some(&root),
        &["mcp", "stdio", "--workspace", root.to_str().unwrap()],
        Some(input),
        &env,
    );
    let mcp_text = format!("{}{}", text(&mcp.stdout), text(&mcp.stderr));
    assert_ne!(mcp.status.code(), Some(0), "{mcp_text}");
    assert!(
        !mcp_text.contains("\"name\":\"mail.send_mail\""),
        "{mcp_text}"
    );
    assert!(
        !mcp_text.contains("\"name\": \"mail.send_mail\""),
        "{mcp_text}"
    );
    assert!(!mcp_text.contains("\"message_id\""), "{mcp_text}");

    let edited = run(
        Some(&root),
        &[
            "policy",
            "set",
            "--workspace",
            root.to_str().unwrap(),
            "--quota",
            "7",
            "--actor",
            "operator",
        ],
        None,
        &env,
    );
    let policy_text = format!("{}{}", text(&edited.stdout), text(&edited.stderr));
    assert_eq!(edited.status.code(), Some(0), "{policy_text}");
    assert!(!policy_text.contains("VERIFIED_OPEN"), "{policy_text}");
    let yaml = fs::read_to_string(root.join("identities.yaml")).unwrap();
    assert!(yaml.contains("default: 7"), "{yaml}");
}

/// REPLY is delivered by the mail transport. A missing alias credential must
/// not close a workspace that never claimed SEND.
#[test]
fn reply_without_send_stays_open_without_an_alias_key() {
    let yaml = allow_all().replace("      - SEND\n", "");
    let (_keep, root) = workspace(&yaml);
    let env = fake_without_secret();
    let verified = run(
        Some(&root),
        &[
            "verify",
            "--workspace",
            root.to_str().unwrap(),
            "--actor",
            "operator",
        ],
        None,
        &env,
    );
    let verify_text = format!("{}{}", text(&verified.stdout), text(&verified.stderr));
    assert_eq!(verified.status.code(), Some(0), "{verify_text}");
    assert!(verify_text.contains("VERIFIED_OPEN"), "{verify_text}");

    let doctor = run(
        Some(&root),
        &["doctor", "--workspace", root.to_str().unwrap()],
        None,
        &env,
    );
    let doctor_text = format!("{}{}", text(&doctor.stdout), text(&doctor.stderr));
    assert_eq!(doctor.status.code(), Some(0), "{doctor_text}");
    assert!(
        !doctor_text.contains("alias_provider_credential"),
        "{doctor_text}"
    );

    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        "\n",
    );
    let mcp = run(
        Some(&root),
        &["mcp", "stdio", "--workspace", root.to_str().unwrap()],
        Some(input),
        &env,
    );
    let mcp_text = format!("{}{}", text(&mcp.stdout), text(&mcp.stderr));
    assert_eq!(mcp.status.code(), Some(0), "{mcp_text}");
    assert!(mcp_text.contains("mail.reply_thread"), "{mcp_text}");
    assert!(!mcp_text.contains("cannot be constructed"), "{mcp_text}");
}

#[test]
fn doctor_and_mail_status_run_while_the_workspace_lock_is_held() {
    let (_keep, root) = workspace(allow_all());
    verify(&root);
    let db = root.join("cases.db");
    let before = fs::read(&db).expect("db");
    let mode_before = fs::metadata(&db).expect("meta").st_mode() & 0o777;
    let lock = aliaster_store::WorkspaceLock::acquire(&root).expect("lock");

    let doctor = run(
        Some(&root),
        &["doctor", "--workspace", root.to_str().unwrap()],
        None,
        &fake_env(),
    );
    let doctor_text = format!("{}{}", text(&doctor.stdout), text(&doctor.stderr));
    assert_eq!(doctor.status.code(), Some(0), "{doctor_text}");
    assert!(
        doctor_text.contains("workspace is in use by another process"),
        "{doctor_text}"
    );
    assert!(!doctor_text.contains(KEY));
    assert!(!doctor_text.contains("paper@example.edu"));
    assert_eq!(fs::read(&db).expect("db"), before);

    let live = run(
        Some(&root),
        &["doctor", "--live", "--workspace", root.to_str().unwrap()],
        None,
        &fake_env(),
    );
    let live_text = format!("{}{}", text(&live.stdout), text(&live.stderr));
    assert_eq!(live.status.code(), Some(0), "{live_text}");
    assert!(
        live_text.contains("workspace is in use by another process"),
        "{live_text}"
    );
    assert!(
        live_text.contains("provider and transport probe passed"),
        "{live_text}"
    );
    assert_eq!(fs::read(&db).expect("db"), before);

    let status = run(
        Some(&root),
        &["mail", "status"],
        None,
        &[
            ("ALIASTER_GMAIL_FAKE", "1"),
            (
                "ALIASTER_CONFIG",
                root.join("identities.yaml").to_str().unwrap(),
            ),
            ("ALIASTER_CASES", db.to_str().unwrap()),
            ("ALIASTER_AGENT", "planner"),
            ("SIMPLELOGIN_API_KEY", KEY),
        ],
    );
    let status_text = format!("{}{}", text(&status.stdout), text(&status.stderr));
    assert_eq!(status.status.code(), Some(0), "{status_text}");
    assert!(
        status_text.contains("\"workspace_in_use\":true"),
        "{status_text}"
    );
    assert!(!status_text.contains("paper@example.edu"));
    assert!(!status_text.contains(KEY));

    let writer = run(
        Some(&root),
        &["verify", "--workspace", root.to_str().unwrap()],
        None,
        &fake_env(),
    );
    let writer_text = format!("{}{}", text(&writer.stdout), text(&writer.stderr));
    assert_eq!(writer.status.code(), Some(2), "{writer_text}");
    assert!(writer_text.contains("workspace_locked"), "{writer_text}");
    assert_eq!(fs::read(&db).expect("db"), before);
    assert_eq!(
        fs::metadata(&db).expect("meta").st_mode() & 0o777,
        mode_before
    );
    drop(lock);
}
