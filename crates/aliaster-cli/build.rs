//! Compile-time provenance for the aliaster binary.
//!
//! Injects the git SHA, dirty-tree digest, build id, UTC timestamp, and the
//! monotonic `ALIASTER_WORKSPACE_COMPAT_VERSION` (Rust 1.0 compatibility pin).

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Monotonic workspace compatibility pin for Rust 1.0. Paired with schema v3.
const WORKSPACE_COMPAT_VERSION: u32 = 1;
/// `cases.db` schema produced by the Rust cutover (`PRAGMA user_version`).
const SCHEMA_VERSION: u32 = 3;

fn main() {
    let version = std::env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION");
    let sha = git_sha();
    let dirty = dirty_digest();
    let build_id = format!("{version}+{sha}{dirty}");
    let timestamp = utc_timestamp();

    println!("cargo:rustc-env=ALIASTER_VERSION={version}");
    println!("cargo:rustc-env=ALIASTER_GIT_SHA={sha}");
    println!("cargo:rustc-env=ALIASTER_TREE_DIRTY_DIGEST={dirty}");
    println!("cargo:rustc-env=ALIASTER_BUILD_ID={build_id}");
    println!("cargo:rustc-env=ALIASTER_BUILD_TIMESTAMP={timestamp}");
    println!("cargo:rustc-env=ALIASTER_WORKSPACE_COMPAT_VERSION={WORKSPACE_COMPAT_VERSION}");
    println!("cargo:rustc-env=ALIASTER_SCHEMA_VERSION={SCHEMA_VERSION}");

    // Refresh provenance when HEAD, the branch ref, the index, or the crates
    // that this binary compiles move. Watching only build.rs and main.rs lets
    // a later aliaster-core edit reuse a stale SHA and dirty digest.
    declare_rebuild_triggers();
}

fn declare_rebuild_triggers() {
    let manifest_dir =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let workspace = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("aliaster-cli crate lives in crates/ under the workspace");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src");
    println!(
        "cargo:rerun-if-changed={}",
        workspace.join("crates/aliaster-core").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        workspace.join("crates/aliaster-store").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        workspace.join("crates/aliaster-secrets").display()
    );
    for sibling in [
        "aliaster-engine",
        "aliaster-mcp",
        "aliaster-provider-sl",
        "aliaster-transport-gmail",
    ] {
        println!(
            "cargo:rerun-if-changed={}",
            workspace.join("crates").join(sibling).display()
        );
    }
    println!(
        "cargo:rerun-if-changed={}",
        workspace.join("Cargo.toml").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        workspace.join("Cargo.lock").display()
    );

    let git_dir = resolve_git_dir(&manifest_dir);
    let head = git_dir.join("HEAD");
    println!("cargo:rerun-if-changed={}", head.display());
    if let Ok(contents) = std::fs::read_to_string(&head) {
        if let Some(reference) = contents.trim().strip_prefix("ref: ") {
            println!(
                "cargo:rerun-if-changed={}",
                git_dir.join(reference.trim()).display()
            );
        }
    }
    println!("cargo:rerun-if-changed={}", git_dir.join("index").display());
}

/// `.git` is a directory in a normal checkout and a `gitdir:` file in a worktree.
fn resolve_git_dir(start: &Path) -> PathBuf {
    let mut dir = Some(start);
    while let Some(current) = dir {
        let candidate = current.join(".git");
        if candidate.is_dir() {
            return candidate;
        }
        if candidate.is_file() {
            let text = std::fs::read_to_string(&candidate)
                .unwrap_or_else(|err| panic!("failed to read {}: {err}", candidate.display()));
            let gitdir = text
                .trim()
                .strip_prefix("gitdir:")
                .unwrap_or_else(|| panic!("{} is not a gitdir pointer", candidate.display()))
                .trim();
            let path = PathBuf::from(gitdir);
            if path.is_absolute() {
                return path;
            }
            return current.join(path);
        }
        dir = current.parent();
    }
    panic!("could not find .git starting from {}", start.display());
}

fn git_sha() -> String {
    let sha = git_text(&["rev-parse", "HEAD"]);
    if sha.len() == 40 && sha.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        sha
    } else {
        panic!("git rev-parse HEAD returned {sha:?}; expected a 40-character SHA");
    }
}

/// Empty on a clean checkout. On a dirty tree, `+dirty.` plus the SHA-256 of
/// `git diff HEAD` (the plan's dirty-tree digest). Untracked-only dirtiness
/// still yields a digest of the empty diff, which is distinct from a clean build.
fn dirty_digest() -> String {
    let porcelain = git_text(&["status", "--porcelain"]);
    if porcelain.is_empty() {
        return String::new();
    }
    let diff = git_bytes(&["diff", "HEAD"]);
    let digest = Sha256::digest(&diff);
    format!("+dirty.{digest:x}")
}

fn utc_timestamp() -> String {
    let output = Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .expect("date -u is required to stamp the build timestamp");
    if !output.status.success() {
        panic!(
            "date -u failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let stamp = String::from_utf8(output.stdout)
        .expect("date output is utf-8")
        .trim()
        .to_string();
    if stamp.len() < 20 {
        panic!("unexpected UTC timestamp {stamp:?}");
    }
    stamp
}

fn git_text(args: &[&str]) -> String {
    String::from_utf8(git_bytes(args))
        .expect("git output is utf-8")
        .trim()
        .to_string()
}

fn git_bytes(args: &[&str]) -> Vec<u8> {
    let output = Command::new("git")
        .args(args)
        .output()
        .unwrap_or_else(|err| panic!("failed to run git {}: {err}", args.join(" ")));
    if !output.status.success() {
        panic!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    output.stdout
}
