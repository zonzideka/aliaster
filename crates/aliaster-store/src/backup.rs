//! Canonical pre-cutover workspace bundle at
//! `<workspace>/.aliaster/backups/pre-rust-<utc_ts>/` (directory 0700, files 0600).

use crate::util::{backup_stamp, case_err, copy_private, ensure_dir, write_private};
use aliaster_core::AliasterError;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const ROOT_FILES: &[&str] = &[
    "identities.yaml",
    ".env",
    "answers.json",
    ".aliaster-secrets.json",
];

const DOT_FILES: &[&str] = &[
    "state.json",
    "discovery.json",
    "mcp-registration.json",
    "cursor-mcp.json",
];

pub struct BackupBundle {
    pub directory: PathBuf,
    pub name: String,
}

pub fn create_pre_rust_bundle(
    workspace: &Path,
    cases_path: &Path,
    now: &str,
) -> Result<BackupBundle, AliasterError> {
    let backups = workspace.join(".aliaster").join("backups");
    ensure_dir(&workspace.join(".aliaster"), 0o700)?;
    ensure_dir(&backups, 0o700)?;
    let base = format!("pre-rust-{}", backup_stamp(now));
    let (directory, name) = unique_dir(&backups, &base)?;
    ensure_dir(&directory, 0o700)?;
    crate::util::set_mode(&directory, 0o700)?;

    let mut files = Vec::new();
    let db_dest = directory.join("cases.db");
    copy_private(cases_path, &db_dest)?;
    files.push("cases.db".to_string());

    for name in ROOT_FILES {
        let src = workspace.join(name);
        if !src.exists() {
            continue;
        }
        copy_private(&src, &directory.join(name))?;
        files.push((*name).to_string());
    }
    for name in DOT_FILES {
        let src = workspace.join(".aliaster").join(name);
        if !src.exists() {
            continue;
        }
        let relative = format!(".aliaster/{name}");
        copy_private(&src, &directory.join(&relative))?;
        files.push(relative);
    }
    let manifest = json!({ "version": 1, "files": files });
    write_private(
        &directory.join("bundle-manifest.json"),
        format!("{manifest}\n").as_bytes(),
    )?;
    Ok(BackupBundle { directory, name })
}

pub fn read_manifest(directory: &Path) -> Result<Vec<String>, AliasterError> {
    let bytes = fs::read(directory.join("bundle-manifest.json"))
        .map_err(|_| case_err("pre-rust backup manifest is missing"))?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| case_err("pre-rust backup manifest is invalid"))?;
    let files = value
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| case_err("pre-rust backup manifest is invalid"))?;
    let mut names = Vec::new();
    for item in files {
        let name = item
            .as_str()
            .ok_or_else(|| case_err("pre-rust backup manifest is invalid"))?;
        if !is_safe_relative(name) {
            return Err(case_err("pre-rust backup manifest path is invalid"));
        }
        names.push(name.to_string());
    }
    Ok(names)
}

pub fn is_safe_relative(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
}

fn unique_dir(parent: &Path, base: &str) -> Result<(PathBuf, String), AliasterError> {
    let mut name = base.to_string();
    let mut directory = parent.join(&name);
    let mut suffix = 2_u32;
    while directory.exists() {
        name = format!("{base}-{suffix}");
        directory = parent.join(&name);
        suffix += 1;
        if suffix > 1000 {
            return Err(case_err("cannot allocate a pre-rust backup directory"));
        }
    }
    Ok((directory, name))
}
