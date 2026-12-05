//! Golden redaction fixture: reverse aliases and bare relay domains are
//! removed, while both registered public aliases stay visible.

use aliaster_core::{
    address_digest, assert_agent_payload, parse_transport_domains, TransportAddressFilter,
    TRANSPORT_DOMAINS_ENV,
};
use serde_json::json;

fn paper_filter() -> TransportAddressFilter {
    let configured = "example.edu";
    assert_eq!(TRANSPORT_DOMAINS_ENV, "ALIASTER_TRANSPORT_DOMAINS");
    assert!(parse_transport_domains(" example.edu, paper.design ").contains("paper.design"));
    TransportAddressFilter::new(
        Vec::<String>::new(),
        [address_digest("hop@hidden.example")],
        ["mybot@simplelogin.co", "Paper@example.edu"],
    )
    .with_transport_domains(Some(configured))
}

#[test]
fn golden_redaction_preserves_public_aliases_only() {
    let filter = paper_filter();

    assert!(!filter.is_transport_address("mybot@simplelogin.co"));
    assert!(!filter.is_transport_address("paper@example.edu"));
    assert!(filter.is_transport_address("ra+bob@simplelogin.co"));
    assert!(filter.is_transport_address("ra+alice@example.edu"));
    assert!(filter.is_transport_address("ra@mail.simplelogin.co"));
    assert!(filter.is_transport_address("hop@hidden.example"));
    assert!(!filter.is_transport_address("team@paper.design"));

    let without_learned = TransportAddressFilter::new(
        Vec::<String>::new(),
        Vec::<[u8; 32]>::new(),
        ["paper@example.edu"],
    );
    assert!(
        !without_learned.is_transport_address("ra+alice@example.edu"),
        "layer 2 is what catches a first-seen custom-domain reverse alias"
    );

    let participants = filter.scrub_participants(
        &[
            "paper@example.edu",
            "mybot@simplelogin.co",
            "ra+alice@example.edu",
            "ra+bob@simplelogin.co",
            "team@paper.design",
            "hop@hidden.example",
        ],
        Some("team@paper.design"),
    );
    assert_eq!(
        participants,
        vec![
            "paper@example.edu".to_string(),
            "mybot@simplelogin.co".to_string(),
            "team@paper.design".to_string(),
        ]
    );

    let preserved = [
        "Mail to mybot@simplelogin.co",
        "Mail to mybot@simplelogin.co!",
        "Mail to paper@example.edu",
        "Invoice from example.edu",
        "Mail to mybot@simplelogin.co and paper@example.edu",
    ];
    for text in preserved {
        let cleaned = filter
            .scrub_text(text)
            .unwrap_or_else(|| panic!("dropped {text}"));
        assert_eq!(cleaned, text);
    }
    for text in [
        "Sent via simplelogin.co relay",
        "via simplelogin.co",
        "ra+bob@simplelogin.co",
        "hello ra+alice@example.edu world",
        "token ya29.secret",
        "refresh_token=abc",
        "begin private key",
        "Mail to mybot@simplelogin.co via ra+bob@simplelogin.co",
    ] {
        assert!(filter.scrub_text(text).is_none(), "kept leak: {text}");
    }

    let labels = filter.scrub_labels(&[
        "INBOX",
        "ra+bob@simplelogin.co",
        "paper@example.edu",
        "via simplelogin.co",
        "mybot@simplelogin.co",
    ]);
    assert_eq!(
        labels,
        vec![
            "INBOX".to_string(),
            "paper@example.edu".to_string(),
            "mybot@simplelogin.co".to_string(),
        ]
    );

    let raw = json!({
        "participants": [
            "paper@example.edu",
            "mybot@simplelogin.co",
            "ra+alice@example.edu",
            "ra+bob@simplelogin.co",
            "team@paper.design"
        ],
        "subject": "Mail to mybot@simplelogin.co and paper@example.edu",
        "snippet": "via simplelogin.co",
        "labels": ["INBOX", "ra+bob@simplelogin.co", "paper@example.edu", "begin private"],
        "message_id": "mid_0123456789abcdef0123456789abcdef",
        "thread_id": "tid_0123456789abcdef0123456789abcdef"
    });
    assert!(assert_agent_payload(&raw, &filter).is_err());

    let cleaned = filter.scrub_value(&raw);
    assert_agent_payload(&cleaned, &filter).expect("scrubbed payload");
    let rendered = cleaned.to_string();
    assert!(rendered.contains("mybot@simplelogin.co"));
    assert!(rendered.contains("paper@example.edu"));
    assert!(!rendered.contains("ra+alice"));
    assert!(!rendered.contains("ra+bob"));
    assert!(cleaned["snippet"].is_null());
    assert_eq!(
        cleaned["subject"],
        "Mail to mybot@simplelogin.co and paper@example.edu"
    );
    let masked = rendered
        .replace("mybot@simplelogin.co", "[WHITELISTED_ALIAS]")
        .replace("paper@example.edu", "[WHITELISTED_ALIAS]")
        .to_lowercase();
    for domain in [
        "simplelogin.co",
        "simplelogin.net",
        "simplelogin.io",
        "simplelogin.com",
        "slmails.com",
    ] {
        assert!(!masked.contains(domain), "bare relay {domain} in {masked}");
    }
    for needle in [
        "refresh_token",
        "reverse_alias",
        "reverse-alias",
        "ya29.",
        "begin private",
    ] {
        assert!(!masked.contains(needle), "{needle} in {masked}");
    }

    let safe = json!({
        "subject": "Mail to mybot@simplelogin.co",
        "snippet": "Mail to paper@example.edu",
        "participants": ["mybot@simplelogin.co", "paper@example.edu"],
        "labels": ["paper@example.edu"]
    });
    assert_agent_payload(&safe, &filter).expect("public aliases are not leaks");

    let suffix = json!({
        "subject": "x!mybot@simplelogin.co",
        "snippet": "see x#mybot@simplelogin.co"
    });
    assert!(
        filter.scrub_text("x!mybot@simplelogin.co").is_none(),
        "a longer local part must not inherit the public-alias whitelist"
    );
    assert!(assert_agent_payload(&suffix, &filter).is_err());

    let forbidden = json!({"reverse_alias": "hidden"});
    assert!(assert_agent_payload(&forbidden, &filter).is_err());
    let provider = json!({"message_id": "0123456789abcdef"});
    assert!(assert_agent_payload(&provider, &filter).is_err());
}
