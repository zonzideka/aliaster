//! Small RFC 5322 builder for Gmail's raw upload.
//!
//! The Message-ID is the deterministic `<mi-...@aliaster.invalid>` value
//! already stored on the outbox entry. Header values cannot inject another
//! header: CR, LF, and other controls are stripped.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;

pub(crate) struct MimeMessage {
    pub to: String,
    pub subject: Option<String>,
    pub body: String,
    pub message_id: String,
    pub in_reply_to: Option<String>,
    pub references: Option<String>,
}

pub(crate) fn render(message: &MimeMessage) -> String {
    let mut lines = Vec::new();
    lines.push(format!("To: {}", sanitize_header(&message.to)));
    if let Some(subject) = message.subject.as_deref().map(sanitize_header) {
        if !subject.is_empty() {
            lines.push(format!("Subject: {subject}"));
        }
    }
    lines.push(format!(
        "Message-ID: {}",
        angle_wrap(&sanitize_header(&message.message_id))
    ));
    if let Some(value) = message.in_reply_to.as_deref().map(sanitize_header) {
        if !value.is_empty() {
            lines.push(format!("In-Reply-To: {value}"));
        }
    }
    if let Some(value) = message.references.as_deref().map(sanitize_header) {
        if !value.is_empty() {
            lines.push(format!("References: {value}"));
        }
    }
    lines.push("MIME-Version: 1.0".to_string());
    lines.push("Content-Type: text/plain; charset=utf-8".to_string());
    lines.push("Content-Transfer-Encoding: base64".to_string());
    let mut text = lines.join("\r\n");
    text.push_str("\r\n\r\n");
    text.push_str(&wrap_base64(&STANDARD.encode(message.body.as_bytes())));
    text.push_str("\r\n");
    text
}

pub(crate) fn encode_raw(message: &str) -> String {
    URL_SAFE_NO_PAD.encode(message.as_bytes())
}

pub(crate) fn sanitize_header(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|ch| {
            let code = ch as u32;
            if code < 32 || code == 127 {
                ' '
            } else {
                ch
            }
        })
        .collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(crate) fn sanitize_body(value: &str) -> String {
    value.chars().filter(|ch| *ch != '\0').collect()
}

fn angle_wrap(value: &str) -> String {
    let text = value.trim();
    if text.starts_with('<') && text.ends_with('>') {
        text.to_string()
    } else {
        format!("<{text}>")
    }
}

fn wrap_base64(value: &str) -> String {
    let mut out = String::new();
    for (index, ch) in value.chars().enumerate() {
        if index > 0 && index % 76 == 0 {
            out.push_str("\r\n");
        }
        out.push(ch);
    }
    out
}
