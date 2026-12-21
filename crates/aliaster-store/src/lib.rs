//! SQLite `cases.db` for the aliaster Rust rewrite (milestone M1).
//!
//! Opening a Python `user_version` 2 database copies a pre-rust backup bundle
//! and upgrades in place to `user_version` 3. `CaseStore::open_readonly` does
//! not take `workspace.lock` and does not migrate. `workspace_compat_version` in
//! `workspace_meta` is the monotonic pin (`1` on Rust 1.0), paired with schema
//! 3. The startup check compares `verified_binary_build_id` as an exact string.

#![forbid(unsafe_code)]

mod backup;
mod build;
mod compat;
mod lock;
mod outbox;
mod records;
mod rollback;
mod schema;
mod snapshot;
mod store;
mod util;

pub use build::{BinaryBuild, StartupPurpose};
pub use compat::exit_code_of;
pub use lock::{LockState, WorkspaceLock};
pub use outbox::NewOperation;
pub use records::{
    CaseWrite, IdentityStateRow, MailRefRow, OperationPatch, ReplyHop, StoreWrite, StoredCase,
    StoredOperation,
};
pub use rollback::{RollbackMode, RollbackOptions, RollbackReport};
pub use store::{CaseStore, OpenOptions};
pub use util::mode_bits;

pub use aliaster_core::{CASES_SCHEMA_VERSION, WORKSPACE_COMPAT_VERSION};
