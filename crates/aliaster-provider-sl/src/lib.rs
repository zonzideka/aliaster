//! SimpleLogin provider for milestone M2.
//!
//! Every alias mutation goes through [`SlctlSession`]. The HTTP client that
//! speaks to SimpleLogin is crate-private and is not a write API. API keys
//! are loaded only through [`aliaster_core::SecretSource`] (the
//! `aliaster-secrets` ranked resolver, or a test double).

#![forbid(unsafe_code)]

mod audit;
mod client;
mod config;
mod discovery;
mod provider;
mod session;

pub use config::{parse_allowlist, parse_readonly, SessionSettings, DEFAULT_BASE_URL};
pub use discovery::DiscoveryDocument;
pub use provider::SimpleLoginProvider;
pub use session::{ContactBinding, CreatedAlias, SlctlSession, ToggleResult};

/// API keys are resolved by `aliaster-secrets` and passed in as a `SecretSource`.
pub use aliaster_secrets::{Declaration, RankedSecretSource, ResolveEnv};

/// SimpleLogin pages are 20 aliases or contacts. A short page is the last page.
pub const PAGE_SIZE: usize = 20;
