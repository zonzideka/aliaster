//! Gmail REST transport for milestone M2.
//!
//! Send, reply, search, and thread reads go through [`GmailTransport`].
//! Search filters each message with [`identity_can_see`]. Thread reads
//! authorize the whole thread, then return every message in it. Desktop
//! consent is [`authorize_gmail`], which binds `127.0.0.1` and writes a
//! 0600 token file. Refresh tokens stay in that file and in an optional
//! 0600 cache; the seed file is never rewritten.

#![forbid(unsafe_code)]

mod isolation;
mod mime;
mod oauth;
mod rest;
mod storage;
mod transport;

pub use isolation::{
    agent_message_fields, agent_thread_fields, filter_search, identity_can_see, project_message,
    scope_addresses, thread_in_scope, MailHeaders,
};
pub use oauth::{authorize_gmail, AuthorizeOptions, LoopbackReady};
pub use transport::{select_reply_address, GmailSettings, GmailTransport, ReplyCandidate};

/// Gmail list page size. Isolation filtering happens after this fetch.
pub const SEARCH_MAX_RESULTS: u32 = 25;

pub const GMAIL_SEND_SCOPE: &str = "https://www.googleapis.com/auth/gmail.send";
pub const GMAIL_READONLY_SCOPE: &str = "https://www.googleapis.com/auth/gmail.readonly";
pub const DEFAULT_API_BASE: &str = "https://gmail.googleapis.com";
pub const DEFAULT_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
