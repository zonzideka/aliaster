//! Agent mail results never carry a reverse alias.

#[path = "common/mod.rs"]
mod support;

use aliaster_core::{assert_agent_payload, ErrorCode, RawThreadView};
use aliaster_engine::{GetThreadRequest, MailService, SearchRequest, SendRequest};
use support::{identities_yaml, message, open_workspace, verify_open, FakeProvider, FakeTransport};

#[tokio::test(flavor = "current_thread")]
async fn search_and_thread_results_hide_reverse_alias() {
    let mut fixture = open_workspace(&identities_yaml("ACTIVE", 20, true));
    verify_open(&mut fixture).await;
    let transport = FakeTransport::new();
    let provider = FakeProvider::new();
    *transport.search_messages.lock().expect("search") = vec![
        message(
            "gmsg-in",
            "gth-in",
            "hello ra+paper@simplelogin.co there",
            &["paper@example.edu", "ra+paper@simplelogin.co"],
            &[
                "paper@example.edu",
                "ra+paper@simplelogin.co",
                "vendor@example.com",
            ],
        ),
        message(
            "gmsg-out",
            "gth-out",
            "other thread",
            &["someone@example.net"],
            &["someone@example.net"],
        ),
    ];
    transport.threads.lock().expect("threads").insert(
        "gth-in".to_string(),
        RawThreadView {
            provider_thread_id: "gth-in".to_string(),
            subject: Some("hello ra+paper@simplelogin.co there".to_string()),
            snippet: Some("see ra+paper@simplelogin.co".to_string()),
            raw_participants: vec![
                "paper@example.edu".to_string(),
                "ra+paper@simplelogin.co".to_string(),
            ],
            labels: vec!["INBOX".to_string(), "ra+paper@simplelogin.co".to_string()],
            messages: vec![
                message(
                    "gmsg-in",
                    "gth-in",
                    "hello ra+paper@simplelogin.co there",
                    &["paper@example.edu"],
                    &["paper@example.edu", "ra+paper@simplelogin.co"],
                ),
                message(
                    "gmsg-follow",
                    "gth-in",
                    "follow up without the alias",
                    &["vendor@example.com"],
                    &["vendor@example.com"],
                ),
            ],
        },
    );

    let mut mail = MailService::new(
        &mut fixture.store,
        &fixture.workspace,
        "planner",
        &transport,
        Some(&provider),
    )
    .expect("mail");
    let missing = mail
        .search_mail(SearchRequest {
            query: "in:inbox".to_string(),
            identity: None,
            max_results: None,
        })
        .await
        .expect_err("two identities");
    assert_eq!(missing.code, ErrorCode::IdentityConfigError);

    let found = mail
        .search_mail(SearchRequest {
            query: "in:inbox".to_string(),
            identity: Some("paper".to_string()),
            max_results: Some(10),
        })
        .await
        .expect("search");
    let results = found
        .get("results")
        .and_then(|value| value.as_array())
        .expect("results");
    assert_eq!(results.len(), 1);
    let rendered = found.to_string();
    assert!(!rendered.contains("ra+"));
    assert!(!rendered.contains("simplelogin"));
    assert!(!rendered.contains("gmsg-"));
    assert!(!rendered.contains("gth-"));
    assert!(rendered.contains("paper@example.edu"));
    assert!(rendered.contains("vendor@example.com"));
    let filter = aliaster_core::TransportAddressFilter::new(
        ["simplelogin.co"],
        None::<[u8; 32]>,
        ["paper@example.edu"],
    );
    assert_agent_payload(&found, &filter).expect("search payload");

    let empty = mail
        .search_mail(SearchRequest {
            query: "in:inbox".to_string(),
            identity: Some("paper".to_string()),
            max_results: Some(0),
        })
        .await
        .expect("empty");
    assert!(empty["results"].as_array().expect("array").is_empty());

    let sent = mail
        .send_mail(SendRequest {
            request_id: "payload-send".to_string(),
            identity: "paper".to_string(),
            recipient: "vendor@example.com".to_string(),
            subject: Some("Hello".to_string()),
            body: Some("Body".to_string()),
            case_id: None,
        })
        .await
        .expect("send");
    let send_json = sent.to_value().to_string();
    assert!(!send_json.contains("ra+"));
    assert!(!send_json.contains("gmsg-"));
    assert!(!send_json.contains("gth-"));
    assert_agent_payload(&sent.to_value(), &filter).expect("send payload");

    transport.threads.lock().expect("threads").insert(
        "gth-1".to_string(),
        RawThreadView {
            provider_thread_id: "gth-1".to_string(),
            subject: Some("Hello".to_string()),
            snippet: Some("Body".to_string()),
            raw_participants: vec![
                "paper@example.edu".to_string(),
                "vendor@example.com".to_string(),
            ],
            labels: vec!["SENT".to_string()],
            messages: vec![
                message(
                    "gmsg-1",
                    "gth-1",
                    "Hello",
                    &["paper@example.edu"],
                    &[
                        "paper@example.edu",
                        "ra+paper@simplelogin.co",
                        "vendor@example.com",
                    ],
                ),
                message(
                    "gmsg-follow",
                    "gth-1",
                    "follow up without the alias",
                    &["vendor@example.com"],
                    &["vendor@example.com"],
                ),
            ],
        },
    );
    let thread = mail
        .get_thread(GetThreadRequest {
            thread_id: sent.thread_id.clone(),
            identity: Some("paper".to_string()),
        })
        .await
        .expect("thread");
    let messages = thread
        .get("messages")
        .and_then(|value| value.as_array())
        .expect("messages");
    assert_eq!(messages.len(), 2);
    let thread_json = thread.to_string();
    assert!(!thread_json.contains("ra+"));
    assert!(!thread_json.contains("simplelogin"));
    assert!(!thread_json.contains("gmsg-"));
    assert!(thread_json.contains("follow up without the alias"));
    assert_agent_payload(&thread, &filter).expect("thread payload");

    let hidden = mail
        .get_thread(GetThreadRequest {
            thread_id: "tid_cccccccccccccccccccccccccccccccc".to_string(),
            identity: Some("paper".to_string()),
        })
        .await
        .expect_err("unknown thread ref");
    assert_eq!(hidden.code, ErrorCode::MailRefNotFound);
    let _ = provider.binds();
}
