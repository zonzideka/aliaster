//! Explicit binary update. Nothing in this module runs at startup, opens
//! `cases.db`, or registers an MCP tool.
//!
//! `--check` reads one GitHub release document and does not take
//! `workspace.lock`. `--install` requires SHA-256, refuses a downgrade, and
//! probes `workspace.lock` without acquiring it. `--rollback` restores
//! `aliaster.prev`.

use aliaster_core::{AliasterError, ErrorCode};
use aliaster_store::{LockState, WorkspaceLock};
use clap::Args;
use flate2::read::GzDecoder;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const REPO: &str = "zonzideka/aliaster";
const MAX_METADATA: u64 = 1024 * 1024;
const MAX_ARCHIVE: u64 = 20 * 1024 * 1024;
const MAX_BINARY: u64 = 15 * 1024 * 1024;
const DEFAULT_CHECK_INTERVAL_SECS: u64 = 24 * 60 * 60;

#[derive(Args, Debug, Clone)]
pub struct UpdateArgs {
    /// Read the latest release. Does not download it and does not take `workspace.lock`.
    #[arg(long)]
    pub check: bool,
    /// Install one tag after SHA-256 verification.
    #[arg(long)]
    pub install: bool,
    /// Restore the binary recorded in `aliaster.prev`.
    #[arg(long)]
    pub rollback: bool,
    /// Honor the auto-check interval. Notify by default. Install only when opted in.
    #[arg(long)]
    pub auto: bool,
    /// Release tag. Required with `--install`.
    #[arg(long)]
    pub tag: Option<String>,
    /// Expected SHA-256 of the archive.
    #[arg(long)]
    pub verify_sha256: Option<String>,
    /// Local release directory. Does not contact GitHub and does not follow URLs.
    #[arg(long)]
    pub fixture: Option<PathBuf>,
    /// Version root. Default is `$XDG_DATA_HOME/aliaster` or `~/.local/share/aliaster`.
    #[arg(long)]
    pub data_dir: Option<PathBuf>,
    /// Symlink directory. Default is `~/.local/bin`.
    #[arg(long)]
    pub bin_dir: Option<PathBuf>,
    /// Workspace whose `workspace.lock` install and rollback must not steal.
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Seconds to poll a held lock. Zero refuses immediately. The lock is never acquired.
    #[arg(long, default_value_t = 0)]
    pub wait_for_lock: u64,
    /// Write `auto_install` in `update.json`. Value is `true` or `false`.
    #[arg(long)]
    pub auto_install: Option<String>,
    /// launchd label to kickstart after install. Ignored when omitted. Not used on other hosts.
    #[arg(long)]
    pub launchd_label: Option<String>,
    /// Print one JSON object on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AssetMeta {
    name: String,
    digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReleaseView {
    tag: String,
    assets: Vec<AssetMeta>,
}

struct CheckReport {
    current: String,
    build: String,
    latest: Option<String>,
    status: &'static str,
    target: String,
    asset: Option<String>,
}

#[derive(Debug)]
struct InstallReport {
    tag: String,
    binary: PathBuf,
    active: PathBuf,
    mcp: PathBuf,
    previous: Option<String>,
    archive_sha256: String,
}

struct Layout {
    data_dir: PathBuf,
    bin_dir: PathBuf,
}

enum RemoteError {
    NotFound,
    Failed(AliasterError),
}

pub fn dispatch(args: UpdateArgs) -> Result<i32, AliasterError> {
    let selected = [
        args.check,
        args.install,
        args.rollback,
        args.auto,
        args.auto_install.is_some(),
    ]
    .into_iter()
    .filter(|flag| *flag)
    .count();
    if selected != 1 {
        return Err(invalid(
            "pass one of --check, --install, --rollback, --auto, or --auto-install",
        ));
    }
    if args.check {
        return check(&args);
    }
    if args.install {
        if args.tag.is_none() {
            return Err(invalid("--install requires --tag"));
        }
        return install(&args);
    }
    if args.rollback {
        return rollback_cmd(&args);
    }
    if args.auto {
        return run_auto(&args);
    }
    let value = args.auto_install.as_deref().unwrap_or("");
    let enabled = match value {
        "true" => true,
        "false" => false,
        _ => {
            return Err(invalid("--auto-install takes true or false"));
        }
    };
    set_auto_install(&args, enabled)
}

pub fn check(args: &UpdateArgs) -> Result<i32, AliasterError> {
    let report = release_report(args)?;
    print_check(&report, args.json)?;
    Ok(0)
}

pub fn install(args: &UpdateArgs) -> Result<i32, AliasterError> {
    let (report, launchd) = install_quietly(args)?;
    if args.json {
        print_json(&install_json(&report, launchd))?;
    } else {
        print_install(&report, launchd);
    }
    note_switched_binary();
    Ok(0)
}

fn install_quietly(args: &UpdateArgs) -> Result<(InstallReport, &'static str), AliasterError> {
    let report = match &args.fixture {
        Some(dir) => install_release(args, &FixtureSource { root: dir.clone() }, None)?,
        None => install_release(args, &GhSource, None)?,
    };
    let launchd = restart_launchd(args.launchd_label.as_deref())?;
    Ok((report, launchd))
}

fn check_release(
    source: &dyn ReleaseSource,
    target: &str,
    current: &str,
    build: &str,
) -> Result<CheckReport, AliasterError> {
    match source.latest() {
        Err(RemoteError::NotFound) => Ok(CheckReport {
            current: current.to_string(),
            build: build.to_string(),
            latest: None,
            status: "no_release",
            target: target.to_string(),
            asset: None,
        }),
        Err(RemoteError::Failed(err)) => Err(err),
        Ok(release) => {
            let asset = select_archive(&release, target).map(|asset| asset.name.clone());
            Ok(CheckReport {
                current: current.to_string(),
                build: build.to_string(),
                status: version_status(current, &release.tag),
                latest: Some(release.tag),
                target: target.to_string(),
                asset,
            })
        }
    }
}

fn install_release(
    args: &UpdateArgs,
    source: &dyn ReleaseSource,
    verifier: Option<&dyn ReleaseSignature>,
) -> Result<InstallReport, AliasterError> {
    let tag = require_tag(args.tag.as_deref().unwrap_or(""))?;
    refuse_downgrade(&crate::binary_build().version, tag)?;
    let layout = layout_from(args)?;
    respect_workspace_lock(args, &layout, tag)?;
    let target = host_target()?;
    let release = match source.by_tag(tag) {
        Ok(release) => release,
        Err(RemoteError::NotFound) => {
            return Err(failed(format!("release tag {tag} was not found")));
        }
        Err(RemoteError::Failed(err)) => return Err(err),
    };
    if release.tag != tag {
        return Err(failed("release document tag does not match --tag"));
    }
    let asset = select_archive(&release, target).ok_or_else(|| {
        failed(format!(
            "release {tag} has no archive for {target}; the archive was not extracted"
        ))
    })?;
    let expected = expected_sha256(args, source, &release, asset, tag)?;
    let bytes = source.fetch(tag, &asset.name)?;
    if bytes.len() as u64 > MAX_ARCHIVE {
        return Err(failed(
            "archive is larger than 20 MB; the archive was not extracted",
        ));
    }
    let actual = sha256_hex(&bytes);
    if !hex_eq(&actual, &expected) {
        return Err(failed(
            "checksum did not match; the archive was not extracted",
        ));
    }
    let signature_name = format!("{}.sig", asset.name);
    let signature = if release
        .assets
        .iter()
        .any(|item| item.name == signature_name)
    {
        Some(source.fetch(tag, &signature_name)?)
    } else {
        None
    };
    apply_signature(&bytes, signature.as_deref(), verifier)?;
    let binary = extract_aliaster(&bytes)?;
    place_binary(&layout, tag, &binary)?;
    let previous = switch_symlinks(&layout, tag)?;
    Ok(InstallReport {
        tag: tag.to_string(),
        binary: version_binary(&layout, tag),
        active: layout.bin_dir.join("aliaster"),
        mcp: layout.bin_dir.join("aliaster-mcp"),
        previous,
        archive_sha256: actual,
    })
}

fn expected_sha256(
    args: &UpdateArgs,
    source: &dyn ReleaseSource,
    release: &ReleaseView,
    asset: &AssetMeta,
    tag: &str,
) -> Result<String, AliasterError> {
    let mut sources = Vec::new();
    if let Some(flag) = &args.verify_sha256 {
        sources.push(normalize_sha256(flag)?);
    }
    if let Some(digest) = &asset.digest {
        sources.push(digest.clone());
    }
    let sidecar = format!("{}.sha256", asset.name);
    if release.assets.iter().any(|item| item.name == sidecar) {
        let text = source.fetch(tag, &sidecar)?;
        let text = String::from_utf8(text)
            .map_err(|_| failed("checksum file is not UTF-8; the archive was not extracted"))?;
        sources.push(parse_sha256_text(&text)?);
    }
    agree_sha256(&sources)
}

fn agree_sha256(sources: &[String]) -> Result<String, AliasterError> {
    let Some(first) = sources.first() else {
        return Err(invalid(
            "no SHA-256 checksum was provided; pass --verify-sha256 or publish a .sha256 asset. The archive was not extracted",
        ));
    };
    if sources.iter().any(|other| !hex_eq(first, other)) {
        return Err(failed(
            "checksum sources disagree; the archive was not extracted",
        ));
    }
    Ok(first.clone())
}

/// Optional signature check. SHA-256 stays mandatory in `install_release`.
/// This build passes no verifier, so a `.sig` asset is not required and is not checked.
pub trait ReleaseSignature {
    fn verify_archive(&self, archive: &[u8], signature: &[u8]) -> Result<(), AliasterError>;
}

fn apply_signature(
    _archive: &[u8],
    signature: Option<&[u8]>,
    verifier: Option<&dyn ReleaseSignature>,
) -> Result<(), AliasterError> {
    let Some(signature) = signature else {
        return Ok(());
    };
    let Some(verifier) = verifier else {
        return Ok(());
    };
    verifier.verify_archive(_archive, signature)
}

fn refuse_downgrade(current: &str, tag: &str) -> Result<(), AliasterError> {
    match (parse_semver(current), parse_semver(tag)) {
        (Some(current_version), Some(tag_version)) if tag_version < current_version => Err(failed(
            "downgrade is refused; the archive was not extracted",
        )),
        (Some(_), Some(_)) => Ok(()),
        _ => Err(failed(
            "version is not comparable, so a downgrade cannot be ruled out; the archive was not extracted",
        )),
    }
}

fn respect_workspace_lock(
    args: &UpdateArgs,
    layout: &Layout,
    tag: &str,
) -> Result<(), AliasterError> {
    let Some(workspace) = args.workspace.as_deref() else {
        return Ok(());
    };
    let state = wait_for_workspace(workspace, args.wait_for_lock)?;
    if state == LockState::Free {
        return Ok(());
    }
    queue_locked_install(layout, tag)?;
    Err(AliasterError::new(
        ErrorCode::WorkspaceLocked,
        "ERROR [workspace_locked]: workspace.lock is held; install was queued and the lock was not taken",
    ))
}

fn wait_for_workspace(workspace: &Path, seconds: u64) -> Result<LockState, AliasterError> {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        match WorkspaceLock::probe(workspace)? {
            LockState::Free => return Ok(LockState::Free),
            LockState::Held if seconds == 0 || Instant::now() >= deadline => {
                return Ok(LockState::Held);
            }
            LockState::Held => thread::sleep(Duration::from_millis(200)),
        }
    }
}

fn queue_locked_install(layout: &Layout, tag: &str) -> Result<(), AliasterError> {
    ensure_dir(&layout.data_dir)?;
    let body = serde_json::to_vec_pretty(&json!({
        "tag": tag,
        "state": "queued",
        "reason": "workspace_locked",
    }))
    .map_err(|_| failed("install queue could not be encoded"))?;
    write_private(&layout.data_dir.join("update-queue.json"), &body)
}

fn rollback_cmd(args: &UpdateArgs) -> Result<i32, AliasterError> {
    let layout = layout_from(args)?;
    respect_workspace_lock(args, &layout, "rollback")?;
    let restored = restore_prev(&layout)?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string(&json!({ "rolled_back_to": restored }))
                .map_err(|_| failed("rollback result could not be encoded"))?
        );
    } else {
        println!("rolled_back_to: {}", restored.display());
    }
    note_switched_binary();
    Ok(0)
}

fn note_switched_binary() {
    eprintln!("this process is still the binary that started it");
    eprintln!("a workspace stays pinned until you run aliaster verify");
    eprintln!("rerun `aliaster mcp install` with the new binary and restart the client");
}

fn restore_prev(layout: &Layout) -> Result<PathBuf, AliasterError> {
    let prev_link = layout.bin_dir.join("aliaster.prev");
    let aliaster = layout.bin_dir.join("aliaster");
    let mcp = layout.bin_dir.join("aliaster-mcp");
    let target = executable_rollback_target(&prev_link)?;
    let saved_aliaster = link_target(&aliaster)?;
    let saved_mcp = link_target(&mcp)?;
    atomic_symlink(&target, &aliaster)?;
    if let Err(err) = atomic_symlink(&target, &mcp) {
        restore_link(&aliaster, saved_aliaster.as_deref());
        return Err(err);
    }
    if let Some(current) = &saved_aliaster {
        if let Err(err) = atomic_symlink(current, &prev_link) {
            restore_link(&aliaster, Some(current));
            restore_link(&mcp, saved_mcp.as_deref());
            return Err(err);
        }
    }
    Ok(target)
}

fn run_auto(args: &UpdateArgs) -> Result<i32, AliasterError> {
    let layout = layout_from(args)?;
    let mut config = load_config(&layout.data_dir)?;
    let now = unix_now();
    if let Some(last) = config.last_auto_check_unix {
        if now.saturating_sub(last) < config.check_interval_secs {
            emit_auto(args.json, &auto_skipped_json(config.auto_install))?;
            return Ok(0);
        }
    }
    let report = release_report(args)?;
    config.last_auto_check_unix = Some(now);
    store_config(&layout.data_dir, &config)?;
    if report.status == "update_available" && config.auto_install {
        if let Some(tag) = report.latest.clone() {
            let mut install_args = args.clone();
            install_args.tag = Some(tag);
            install_args.launchd_label =
                install_args.launchd_label.clone().or(config.launchd_label);
            let (installed, launchd) = install_quietly(&install_args)?;
            if args.json {
                print_json(&auto_installed_json(&report, &installed, launchd))?;
            } else {
                print_check(&report, false)?;
                print_install(&installed, launchd);
            }
            note_switched_binary();
            return Ok(0);
        }
    }
    let mut body = check_json(&report);
    if report.status == "update_available" {
        body["notify"] = json!("update_available");
        body["auto_install"] = json!(false);
    }
    emit_auto(args.json, &body)
}

fn emit_auto(json_output: bool, body: &Value) -> Result<i32, AliasterError> {
    if json_output {
        print_json(body)?;
        return Ok(0);
    }
    if body.get("reason").and_then(Value::as_str) == Some("within check interval") {
        println!("status: {}", body["status"].as_str().unwrap_or("skipped"));
        println!("reason: within check interval");
        println!(
            "auto_install: {}",
            body["auto_install"].as_bool().unwrap_or(false)
        );
        return Ok(0);
    }
    println!("current: {}", body["current"].as_str().unwrap_or(""));
    println!("build: {}", body["build"].as_str().unwrap_or(""));
    println!("latest: {}", body["latest"].as_str().unwrap_or(""));
    println!("status: {}", body["status"].as_str().unwrap_or(""));
    println!("target: {}", body["target"].as_str().unwrap_or(""));
    println!("asset: {}", body["asset"].as_str().unwrap_or(""));
    if body.get("notify").is_some() {
        println!("notify: update_available");
        println!("auto_install: false");
    }
    Ok(0)
}

fn auto_skipped_json(auto_install: bool) -> Value {
    json!({
        "status": "skipped",
        "reason": "within check interval",
        "auto_install": auto_install,
    })
}

fn auto_installed_json(report: &CheckReport, installed: &InstallReport, launchd: &str) -> Value {
    let mut body = check_json(report);
    let install = install_json(installed, launchd);
    if let (Some(body), Some(install)) = (body.as_object_mut(), install.as_object()) {
        for (key, value) in install {
            body.insert(key.clone(), value.clone());
        }
    }
    body["auto_install"] = json!(true);
    body
}

fn release_report(args: &UpdateArgs) -> Result<CheckReport, AliasterError> {
    let target = host_target()?.to_string();
    let build = crate::binary_build();
    match &args.fixture {
        Some(dir) => check_release(
            &FixtureSource { root: dir.clone() },
            &target,
            &build.version,
            &build.build_id,
        ),
        None => check_release(&GhSource, &target, &build.version, &build.build_id),
    }
}

fn print_check(report: &CheckReport, json_output: bool) -> Result<(), AliasterError> {
    if json_output {
        print_json(&check_json(report))?;
    } else {
        println!("current: {}", report.current);
        println!("build: {}", report.build);
        println!("latest: {}", report.latest.as_deref().unwrap_or(""));
        println!("status: {}", report.status);
        println!("target: {}", report.target);
        println!("asset: {}", report.asset.as_deref().unwrap_or(""));
    }
    Ok(())
}

fn executable_rollback_target(prev_link: &Path) -> Result<PathBuf, AliasterError> {
    let raw = link_target(prev_link)?
        .ok_or_else(|| failed("aliaster.prev is missing; rollback was not performed"))?;
    let resolved = if raw.is_absolute() {
        raw
    } else {
        prev_link
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(raw)
    };
    let meta = fs::symlink_metadata(&resolved).map_err(|_| {
        failed("aliaster.prev does not point at an executable file; rollback was not performed")
    })?;
    if !meta.file_type().is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err(failed(
            "aliaster.prev does not point at an executable file; rollback was not performed",
        ));
    }
    Ok(resolved)
}

fn set_auto_install(args: &UpdateArgs, enabled: bool) -> Result<i32, AliasterError> {
    let layout = layout_from(args)?;
    let mut config = load_config(&layout.data_dir)?;
    config.auto_install = enabled;
    store_config(&layout.data_dir, &config)?;
    if args.json {
        print_json(&json!({ "auto_install": enabled }))?;
    } else {
        println!("auto_install: {enabled}");
    }
    Ok(0)
}

fn print_json(value: &Value) -> Result<(), AliasterError> {
    println!(
        "{}",
        serde_json::to_string(value).map_err(|_| failed("result could not be encoded"))?
    );
    Ok(())
}

fn check_json(report: &CheckReport) -> Value {
    json!({
        "current": report.current,
        "build": report.build,
        "latest": report.latest,
        "status": report.status,
        "target": report.target,
        "asset": report.asset,
    })
}

fn install_json(report: &InstallReport, launchd: &str) -> Value {
    json!({
        "installed": report.tag,
        "binary": report.binary,
        "active": report.active,
        "mcp": report.mcp,
        "previous": report.previous,
        "archive_sha256": report.archive_sha256,
        "launchd": launchd,
        "workspace_verify": "required",
    })
}

fn print_install(report: &InstallReport, launchd: &str) {
    println!("installed: {}", report.tag);
    println!("binary: {}", report.binary.display());
    println!("active: {}", report.active.display());
    println!("mcp: {}", report.mcp.display());
    println!(
        "previous: {}",
        report.previous.as_deref().unwrap_or_default()
    );
    println!("archive_sha256: {}", report.archive_sha256);
    println!("launchd: {launchd}");
}

#[derive(Debug, Clone)]
struct UpdateConfig {
    check_interval_secs: u64,
    auto_install: bool,
    launchd_label: Option<String>,
    last_auto_check_unix: Option<u64>,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            check_interval_secs: DEFAULT_CHECK_INTERVAL_SECS,
            auto_install: false,
            launchd_label: None,
            last_auto_check_unix: None,
        }
    }
}

fn load_config(data_dir: &Path) -> Result<UpdateConfig, AliasterError> {
    let path = data_dir.join("update.json");
    match fs::symlink_metadata(&path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(UpdateConfig::default()),
        Err(err) => Err(failed(format!("update config could not be read ({err})"))),
        Ok(meta) if meta.file_type().is_symlink() => Err(invalid("update.json is a symlink")),
        Ok(meta) if !meta.is_file() => Err(invalid("update.json is not a file")),
        Ok(_) => {
            let bytes = read_regular(&path, MAX_METADATA)?;
            let value: Value =
                serde_json::from_slice(&bytes).map_err(|_| failed("update config was not JSON"))?;
            Ok(UpdateConfig {
                check_interval_secs: value
                    .get("check_interval_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(DEFAULT_CHECK_INTERVAL_SECS),
                auto_install: value
                    .get("auto_install")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                launchd_label: value
                    .get("launchd_label")
                    .and_then(Value::as_str)
                    .filter(|label| !label.is_empty())
                    .map(str::to_string),
                last_auto_check_unix: value.get("last_auto_check_unix").and_then(Value::as_u64),
            })
        }
    }
}

fn store_config(data_dir: &Path, config: &UpdateConfig) -> Result<(), AliasterError> {
    ensure_dir(data_dir)?;
    let body = serde_json::to_vec_pretty(&json!({
        "check_interval_secs": config.check_interval_secs,
        "auto_install": config.auto_install,
        "launchd_label": config.launchd_label,
        "last_auto_check_unix": config.last_auto_check_unix,
    }))
    .map_err(|_| failed("update config could not be encoded"))?;
    write_private(&data_dir.join("update.json"), &body)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), AliasterError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(invalid(format!("{} is not a regular file", path.display())));
        }
    }
    let tmp = path.with_file_name(format!(".update-tmp-{}", unique_suffix()));
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|err| failed(format!("{} could not be written ({err})", path.display())))?;
        file.write_all(bytes)
            .map_err(|err| failed(format!("{} could not be written ({err})", path.display())))?;
        file.sync_all().ok();
    }
    fs::rename(&tmp, path).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        failed(format!("{} could not be written ({err})", path.display()))
    })?;
    Ok(())
}

fn restart_launchd(label: Option<&str>) -> Result<&'static str, AliasterError> {
    let Some(label) = label else {
        return Ok("not_configured");
    };
    require_launchd_label(label)?;
    if !cfg!(target_os = "macos") {
        eprintln!(
            "launchd restart is configured but this host is not macOS; the service was not restarted"
        );
        return Ok("skipped");
    }
    let uid = Command::new("id")
        .arg("-u")
        .output()
        .map_err(|err| failed(format!("launchd uid could not be read ({err})")))?;
    if !uid.status.success() {
        return Err(failed("launchd uid could not be read"));
    }
    let uid = String::from_utf8_lossy(&uid.stdout);
    let target = format!("gui/{}/{label}", uid.trim());
    let status = Command::new("launchctl")
        .args(["kickstart", "-k", &target])
        .status()
        .map_err(|err| failed(format!("launchd restart failed ({err})")))?;
    if !status.success() {
        return Err(failed("launchd restart failed"));
    }
    Ok("restarted")
}

fn require_launchd_label(label: &str) -> Result<(), AliasterError> {
    if !valid_component(label) || label.len() > 128 {
        return Err(invalid("launchd label is not usable"));
    }
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

trait ReleaseSource {
    fn latest(&self) -> Result<ReleaseView, RemoteError>;
    fn by_tag(&self, tag: &str) -> Result<ReleaseView, RemoteError>;
    fn fetch(&self, tag: &str, name: &str) -> Result<Vec<u8>, AliasterError>;
}

struct FixtureSource {
    root: PathBuf,
}

impl ReleaseSource for FixtureSource {
    fn latest(&self) -> Result<ReleaseView, RemoteError> {
        match read_fixture_json(&self.root.join("latest.json"))? {
            Some(release) => Ok(release),
            None => Err(RemoteError::NotFound),
        }
    }

    fn by_tag(&self, tag: &str) -> Result<ReleaseView, RemoteError> {
        let path = self.root.join("tags").join(format!("{tag}.json"));
        if let Some(release) = read_fixture_json(&path)? {
            return Ok(release);
        }
        match self.latest() {
            Ok(release) if release.tag == tag => Ok(release),
            Ok(_) => Err(RemoteError::NotFound),
            Err(err) => Err(err),
        }
    }

    fn fetch(&self, _tag: &str, name: &str) -> Result<Vec<u8>, AliasterError> {
        require_asset_name(name)?;
        let path = self.root.join("files").join(name);
        if path.parent() != Some(self.root.join("files").as_path()) {
            return Err(invalid("release asset name is not usable"));
        }
        read_regular(&path, MAX_ARCHIVE)
    }
}

struct GhSource;

impl ReleaseSource for GhSource {
    fn latest(&self) -> Result<ReleaseView, RemoteError> {
        let bytes = gh_api(&release_api_path("latest"))?;
        parse_release(&bytes).map_err(RemoteError::Failed)
    }

    fn by_tag(&self, tag: &str) -> Result<ReleaseView, RemoteError> {
        let bytes = gh_api(&release_api_path(&format!("tags/{tag}")))?;
        let release = parse_release(&bytes).map_err(RemoteError::Failed)?;
        if release.tag != tag {
            return Err(RemoteError::Failed(failed(
                "release document tag does not match --tag",
            )));
        }
        Ok(release)
    }

    fn fetch(&self, tag: &str, name: &str) -> Result<Vec<u8>, AliasterError> {
        require_asset_name(name)?;
        let dir = incoming_dir(&env::temp_dir())?;
        let guard = DirGuard(Some(dir.clone()));
        let output = run_gh(&gh_download_args(tag, name, &dir))?;
        if !output.status.success() {
            return Err(match map_gh_failure(&output) {
                RemoteError::NotFound => failed(format!("release asset {name} was not found")),
                RemoteError::Failed(err) => err,
            });
        }
        let bytes = read_regular(&dir.join(name), MAX_ARCHIVE)?;
        drop(guard);
        Ok(bytes)
    }
}

fn gh_api(path: &str) -> Result<Vec<u8>, RemoteError> {
    let output = run_gh(&gh_api_args(path)).map_err(RemoteError::Failed)?;
    if !output.status.success() {
        return Err(map_gh_failure(&output));
    }
    if output.stdout.len() as u64 > MAX_METADATA {
        return Err(RemoteError::Failed(failed(
            "release response is larger than 1 MB",
        )));
    }
    Ok(output.stdout)
}

fn gh_api_args(path: &str) -> Vec<String> {
    vec![
        "api".to_string(),
        "--hostname".to_string(),
        "github.com".to_string(),
        path.to_string(),
    ]
}

fn gh_download_args(tag: &str, name: &str, dir: &Path) -> Vec<String> {
    vec![
        "release".to_string(),
        "download".to_string(),
        tag.to_string(),
        "--repo".to_string(),
        format!("github.com/{REPO}"),
        "--pattern".to_string(),
        name.to_string(),
        "--dir".to_string(),
        dir.display().to_string(),
    ]
}

fn release_api_path(kind: &str) -> String {
    format!("repos/{REPO}/releases/{kind}")
}

fn run_gh(args: &[String]) -> Result<std::process::Output, AliasterError> {
    Command::new("gh")
        .args(args)
        .env("GH_PROMPT_DISABLED", "1")
        .env("GH_NO_UPDATE_NOTIFIER", "1")
        .env("GH_HOST", "github.com")
        .output()
        .map_err(|err| failed(format!("gh is required to read GitHub releases ({err})")))
}

fn map_gh_failure(output: &std::process::Output) -> RemoteError {
    let stderr = redact(&String::from_utf8_lossy(&output.stderr));
    let stdout = redact(&String::from_utf8_lossy(&output.stdout));
    let combined = format!("{stderr}\n{stdout}");
    let lowered = combined.to_ascii_lowercase();
    if combined.contains("HTTP 404") || lowered.contains("release not found") {
        return RemoteError::NotFound;
    }
    let detail: String = stderr.chars().take(300).collect();
    let detail = if detail.trim().is_empty() {
        "gh failed".to_string()
    } else {
        detail
    };
    RemoteError::Failed(failed(format!("GitHub release request failed: {detail}")))
}

fn redact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(marker) = token_marker(rest) {
            out.push_str("[redacted]");
            rest = &rest[marker..];
            let skip = rest
                .find(|ch: char| ch.is_whitespace())
                .unwrap_or(rest.len());
            rest = &rest[skip..];
            continue;
        }
        let ch = rest.chars().next().expect("rest is not empty");
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    out
}

fn token_marker(text: &str) -> Option<usize> {
    const MARKERS: &[&str] = &["ghp_", "gho_", "github_pat_", "Bearer ", "bearer "];
    for marker in MARKERS {
        if text.starts_with(marker) {
            return Some(marker.len());
        }
    }
    None
}

fn read_fixture_json(path: &Path) -> Result<Option<ReleaseView>, RemoteError> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(RemoteError::Failed(failed(format!(
            "release document could not be read ({err})"
        )))),
        Ok(meta) if meta.file_type().is_symlink() => Err(RemoteError::Failed(invalid(
            "release document is a symlink",
        ))),
        Ok(meta) if !meta.is_file() => Err(RemoteError::Failed(invalid(
            "release document is not a file",
        ))),
        Ok(_) => {
            let bytes = read_regular(path, MAX_METADATA).map_err(RemoteError::Failed)?;
            parse_release(&bytes).map(Some).map_err(RemoteError::Failed)
        }
    }
}

fn parse_release(bytes: &[u8]) -> Result<ReleaseView, AliasterError> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| failed("release response was not a JSON object"))?;
    let Some(tag) = value.get("tag_name").and_then(Value::as_str) else {
        return Err(failed("release response has no tag"));
    };
    let tag = require_tag(tag)?;
    let items = value
        .get("assets")
        .and_then(Value::as_array)
        .ok_or_else(|| failed("release response has no assets array"))?;
    let mut assets = Vec::new();
    for item in items {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        if require_asset_name(name).is_err() {
            continue;
        }
        assets.push(AssetMeta {
            name: name.to_string(),
            digest: parse_digest(item)?,
        });
    }
    Ok(ReleaseView {
        tag: tag.to_string(),
        assets,
    })
}

fn parse_digest(item: &Value) -> Result<Option<String>, AliasterError> {
    match item.get("digest").and_then(Value::as_str) {
        None | Some("") => Ok(None),
        Some(text) => {
            let hex = text
                .strip_prefix("sha256:")
                .ok_or_else(|| failed("asset digest is not sha256"))?;
            Ok(Some(normalize_sha256(hex)?))
        }
    }
}

fn select_archive<'a>(release: &'a ReleaseView, target: &str) -> Option<&'a AssetMeta> {
    candidate_names(&release.tag, target)
        .iter()
        .find_map(|name| release.assets.iter().find(|asset| &asset.name == name))
}

fn candidate_names(tag: &str, target: &str) -> Vec<String> {
    let mut names = vec![format!("aliaster-{tag}-{target}.tar.gz")];
    if let Some(rest) = tag.strip_prefix('v') {
        if !rest.is_empty() {
            names.push(format!("aliaster-{rest}-{target}.tar.gz"));
        }
    }
    names
}

fn version_status(current: &str, latest: &str) -> &'static str {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(current), Some(latest)) => match current.cmp(&latest) {
            Ordering::Less => "update_available",
            Ordering::Equal => "up_to_date",
            Ordering::Greater => "ahead",
        },
        _ => "uncomparable",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreId {
    Num(u64),
    Text(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Semver {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<PreId>,
}

impl PartialOrd for Semver {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Semver {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch)) {
            Ordering::Equal => cmp_pre(&self.pre, &other.pre),
            ordering => ordering,
        }
    }
}

fn cmp_pre(left: &[PreId], right: &[PreId]) -> Ordering {
    if left.is_empty() && right.is_empty() {
        return Ordering::Equal;
    }
    if left.is_empty() {
        return Ordering::Greater;
    }
    if right.is_empty() {
        return Ordering::Less;
    }
    for (lhs, rhs) in left.iter().zip(right.iter()) {
        let ordering = match (lhs, rhs) {
            (PreId::Num(lhs), PreId::Num(rhs)) => lhs.cmp(rhs),
            (PreId::Text(lhs), PreId::Text(rhs)) => lhs.cmp(rhs),
            (PreId::Num(_), PreId::Text(_)) => Ordering::Less,
            (PreId::Text(_), PreId::Num(_)) => Ordering::Greater,
        };
        if ordering != Ordering::Equal {
            return ordering;
        }
    }
    left.len().cmp(&right.len())
}

fn parse_semver(raw: &str) -> Option<Semver> {
    let raw = raw.strip_prefix('v').unwrap_or(raw);
    let raw = raw.split_once('+').map(|(core, _)| core).unwrap_or(raw);
    let (numbers, pre_text) = match raw.split_once('-') {
        Some((numbers, pre)) => (numbers, Some(pre)),
        None => (raw, None),
    };
    let mut parts = numbers.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let pre = match pre_text {
        None => Vec::new(),
        Some(text) => parse_pre(text)?,
    };
    Some(Semver {
        major,
        minor,
        patch,
        pre,
    })
}

fn parse_pre(text: &str) -> Option<Vec<PreId>> {
    if text.is_empty() {
        return None;
    }
    let mut ids = Vec::new();
    for id in text.split('.') {
        if id.is_empty() || !id.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-') {
            return None;
        }
        if id.bytes().all(|byte| byte.is_ascii_digit()) {
            if id.len() > 1 && id.starts_with('0') {
                return None;
            }
            ids.push(PreId::Num(id.parse().ok()?));
        } else {
            ids.push(PreId::Text(id.to_string()));
        }
    }
    Some(ids)
}

fn extract_aliaster(archive: &[u8]) -> Result<Vec<u8>, AliasterError> {
    if archive.len() as u64 > MAX_ARCHIVE {
        return Err(failed(
            "archive is larger than 20 MB; the archive was not extracted",
        ));
    }
    let decoder = GzDecoder::new(archive);
    let mut tar = tar::Archive::new(decoder);
    tar.set_preserve_permissions(false);
    tar.set_unpack_xattrs(false);
    let entries = tar
        .entries()
        .map_err(|_| failed("archive could not be read; the archive was not extracted"))?;
    let mut found: Option<Vec<u8>> = None;
    for entry in entries {
        let mut entry = entry.map_err(|_| {
            failed("archive member could not be read; the archive was not extracted")
        })?;
        let kind = entry.header().entry_type();
        let raw_path = entry.path().map_err(|_| {
            failed("archive member path could not be read; the archive was not extracted")
        })?;
        let name = member_name(&raw_path)?;
        if kind.is_dir() && name.is_empty() {
            continue;
        }
        if name != "aliaster" || !kind.is_file() {
            return Err(failed(
                "archive member is not the aliaster binary; the archive was not extracted",
            ));
        }
        if found.is_some() {
            return Err(failed(
                "archive contains more than one aliaster binary; the archive was not extracted",
            ));
        }
        let declared = entry.size();
        found = Some(read_member(&mut entry, declared)?);
    }
    found.ok_or_else(|| failed("archive has no aliaster binary; the archive was not extracted"))
}

fn member_name(path: &Path) -> Result<String, AliasterError> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
            _ => {
                return Err(failed(
                    "archive path escapes the archive; the archive was not extracted",
                ));
            }
        }
    }
    if parts.len() > 1 {
        return Err(failed(
            "archive member is not the aliaster binary; the archive was not extracted",
        ));
    }
    Ok(parts.pop().unwrap_or_default())
}

fn read_member(entry: &mut impl Read, declared: u64) -> Result<Vec<u8>, AliasterError> {
    if declared == 0 || declared >= MAX_BINARY {
        return Err(failed(
            "archive member is not under 15 MB; the archive was not extracted",
        ));
    }
    let mut buf = Vec::new();
    entry
        .take(MAX_BINARY)
        .read_to_end(&mut buf)
        .map_err(|_| failed("archive member could not be read; the archive was not extracted"))?;
    if buf.len() as u64 != declared {
        return Err(failed(
            "archive member length does not match its header; the archive was not extracted",
        ));
    }
    Ok(buf)
}

fn layout_from(args: &UpdateArgs) -> Result<Layout, AliasterError> {
    let data_dir = match &args.data_dir {
        Some(path) => absolutize(path),
        None => default_data_dir()?,
    };
    let bin_dir = match &args.bin_dir {
        Some(path) => absolutize(path),
        None => default_bin_dir()?,
    };
    Ok(Layout { data_dir, bin_dir })
}

fn default_data_dir() -> Result<PathBuf, AliasterError> {
    if let Some(xdg) = env::var_os("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("aliaster"));
        }
    }
    Ok(home_dir()?.join(".local/share/aliaster"))
}

fn default_bin_dir() -> Result<PathBuf, AliasterError> {
    Ok(home_dir()?.join(".local/bin"))
}

fn home_dir() -> Result<PathBuf, AliasterError> {
    env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| failed("HOME is not set"))
}

fn absolutize(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    }
}

fn place_binary(layout: &Layout, tag: &str, bytes: &[u8]) -> Result<(), AliasterError> {
    let versions = ensure_dir(&layout.data_dir.join("versions"))?;
    let dir = ensure_dir(&versions.join(tag))?;
    let path = dir.join("aliaster");
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(failed(
                "installed version path is not a regular file; it was left in place",
            ));
        }
        Ok(meta) => {
            if meta.len() >= MAX_BINARY {
                return Err(failed(
                    "that version is already installed with different bytes; it was left in place",
                ));
            }
            let existing = fs::read(&path)
                .map_err(|err| failed(format!("installed version could not be read ({err})")))?;
            if sha256_hex(&existing) == sha256_hex(bytes) {
                return Ok(());
            }
            return Err(failed(
                "that version is already installed with different bytes; it was left in place",
            ));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(failed(format!(
                "installed version could not be read ({err})"
            )));
        }
    }
    let tmp = dir.join(format!(".aliaster-bin-{}", unique_suffix()));
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&tmp)
            .map_err(|err| failed(format!("version file could not be created ({err})")))?;
        file.write_all(bytes)
            .map_err(|err| failed(format!("version file could not be written ({err})")))?;
        let mut permissions = file
            .metadata()
            .map_err(|err| failed(format!("version file could not be read ({err})")))?
            .permissions();
        permissions.set_mode(0o755);
        file.set_permissions(permissions)
            .map_err(|err| failed(format!("version file could not be written ({err})")))?;
        file.sync_all().ok();
    }
    fs::rename(&tmp, &path).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        failed(format!("version file could not be saved ({err})"))
    })?;
    Ok(())
}

fn switch_symlinks(layout: &Layout, tag: &str) -> Result<Option<String>, AliasterError> {
    ensure_dir(&layout.bin_dir)?;
    let binary = version_binary(layout, tag);
    let previous = active_tag(layout).filter(|current| current != tag);
    let aliaster = layout.bin_dir.join("aliaster");
    let mcp = layout.bin_dir.join("aliaster-mcp");
    let prev_link = layout.bin_dir.join("aliaster.prev");
    let versions_previous = layout.data_dir.join("versions").join("previous");
    let saved_aliaster = link_target(&aliaster)?;
    link_target(&mcp)?;
    let saved_prev = if previous.is_some() {
        Some(link_target(&prev_link)?)
    } else {
        None
    };
    let saved_versions_previous = if previous.is_some() {
        Some(link_target(&versions_previous)?)
    } else {
        None
    };
    if let Some(old) = &previous {
        let old_binary = version_binary(layout, old);
        atomic_symlink(Path::new(old), &versions_previous)?;
        if let Err(err) = atomic_symlink(&old_binary, &prev_link) {
            restore_link(
                &versions_previous,
                saved_versions_previous.as_ref().and_then(Option::as_deref),
            );
            return Err(err);
        }
    }
    if let Err(err) = atomic_symlink(&binary, &aliaster) {
        if previous.is_some() {
            restore_link(&prev_link, saved_prev.as_ref().and_then(Option::as_deref));
            restore_link(
                &versions_previous,
                saved_versions_previous.as_ref().and_then(Option::as_deref),
            );
        }
        return Err(err);
    }
    if let Err(err) = atomic_symlink(&binary, &mcp) {
        restore_link(&aliaster, saved_aliaster.as_deref());
        if previous.is_some() {
            restore_link(&prev_link, saved_prev.as_ref().and_then(Option::as_deref));
            restore_link(
                &versions_previous,
                saved_versions_previous.as_ref().and_then(Option::as_deref),
            );
        }
        return Err(err);
    }
    Ok(previous)
}

fn lexical_path(path: &Path) -> PathBuf {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => match parts.last() {
                Some(Component::Normal(_) | Component::CurDir) => {
                    parts.pop();
                }
                Some(Component::ParentDir) | None => parts.push(Component::ParentDir),
                Some(Component::RootDir | Component::Prefix(_)) => {}
            },
            other => parts.push(other),
        }
    }
    parts.iter().collect()
}

fn version_binary(layout: &Layout, tag: &str) -> PathBuf {
    layout.data_dir.join("versions").join(tag).join("aliaster")
}

fn active_tag(layout: &Layout) -> Option<String> {
    let link = layout.bin_dir.join("aliaster");
    let target = fs::read_link(&link).ok()?;
    let joined = if target.is_absolute() {
        target
    } else {
        link.parent()?.join(target)
    };
    let full = lexical_path(&joined);
    let versions = lexical_path(&layout.data_dir.join("versions"));
    let rel = full.strip_prefix(&versions).ok()?;
    let mut parts = rel.components();
    let tag = parts.next()?.as_os_str().to_str()?;
    let file = parts.next()?.as_os_str();
    if parts.next().is_some() || file != "aliaster" || require_tag(tag).is_err() {
        return None;
    }
    Some(tag.to_string())
}

fn link_target(link: &Path) -> Result<Option<PathBuf>, AliasterError> {
    match fs::symlink_metadata(link) {
        Ok(meta) if meta.file_type().is_symlink() => fs::read_link(link)
            .map(Some)
            .map_err(|err| failed(format!("{} could not be read ({err})", link.display()))),
        Ok(_) => Err(failed(format!(
            "{} exists and is not a symlink; it was left in place",
            link.display()
        ))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(failed(format!(
            "{} could not be read ({err})",
            link.display()
        ))),
    }
}

fn restore_link(link: &Path, previous: Option<&Path>) {
    match previous {
        Some(target) => {
            let _ = atomic_symlink(target, link);
        }
        None => {
            let _ = fs::remove_file(link);
        }
    }
}

fn atomic_symlink(target: &Path, link: &Path) -> Result<(), AliasterError> {
    match fs::symlink_metadata(link) {
        Ok(meta) if meta.file_type().is_symlink() => {}
        Ok(_) => {
            return Err(failed(format!(
                "{} exists and is not a symlink; it was left in place",
                link.display()
            )));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(failed(format!(
                "{} could not be read ({})",
                link.display(),
                err
            )));
        }
    }
    let parent = link
        .parent()
        .ok_or_else(|| failed("symlink has no parent"))?;
    let tmp = parent.join(format!(".aliaster-link-{}", unique_suffix()));
    std::os::unix::fs::symlink(target, &tmp)
        .map_err(|err| failed(format!("symlink could not be created ({err})")))?;
    fs::rename(&tmp, link).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        failed(format!("{} could not be switched ({err})", link.display()))
    })?;
    Ok(())
}

fn ensure_dir(path: &Path) -> Result<PathBuf, AliasterError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(failed(format!("{} is a symlink", path.display())))
        }
        Ok(meta) if meta.is_dir() => Ok(path.to_path_buf()),
        Ok(_) => Err(failed(format!("{} is not a directory", path.display()))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                if parent != Path::new("") && !parent.exists() {
                    ensure_dir(parent)?;
                }
            }
            fs::create_dir(path).map_err(|err| {
                failed(format!("{} could not be created ({err})", path.display()))
            })?;
            let mut permissions = fs::metadata(path)
                .map_err(|err| failed(format!("{} could not be read ({err})", path.display())))?
                .permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(path, permissions).map_err(|err| {
                failed(format!("{} could not be created ({err})", path.display()))
            })?;
            Ok(path.to_path_buf())
        }
        Err(err) => Err(failed(format!(
            "{} could not be read ({err})",
            path.display()
        ))),
    }
}

fn incoming_dir(parent: &Path) -> Result<PathBuf, AliasterError> {
    let path = parent.join(format!(".aliaster-update-{}", unique_suffix()));
    fs::create_dir(&path)
        .map_err(|err| failed(format!("download directory could not be created ({err})")))?;
    let mut permissions = fs::metadata(&path)
        .map_err(|err| failed(format!("download directory could not be read ({err})")))?
        .permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(&path, permissions)
        .map_err(|err| failed(format!("download directory could not be created ({err})")))?;
    Ok(path)
}

struct DirGuard(Option<PathBuf>);

impl Drop for DirGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_dir_all(path);
        }
    }
}

fn read_regular(path: &Path, limit: u64) -> Result<Vec<u8>, AliasterError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| failed(format!("{} could not be read ({err})", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(invalid(format!("{} is a symlink", path.display())));
    }
    if !meta.is_file() {
        return Err(invalid(format!("{} is not a file", path.display())));
    }
    if meta.len() > limit {
        return Err(failed(format!(
            "{} is larger than the allowed size",
            path.display()
        )));
    }
    let file = File::open(path)
        .map_err(|err| failed(format!("{} could not be read ({err})", path.display())))?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| failed(format!("{} could not be read ({err})", path.display())))?;
    if bytes.len() as u64 > limit {
        return Err(failed(format!(
            "{} is larger than the allowed size",
            path.display()
        )));
    }
    Ok(bytes)
}

fn require_tag(tag: &str) -> Result<&str, AliasterError> {
    if !valid_component(tag) || tag.len() > 128 {
        return Err(invalid("release tag is not usable"));
    }
    if matches!(
        tag.to_ascii_lowercase().as_str(),
        "main" | "master" | "head" | "develop" | "latest" | "previous"
    ) {
        return Err(invalid(
            "release tag is a moving name or the previous-version link",
        ));
    }
    Ok(tag)
}

fn require_asset_name(name: &str) -> Result<(), AliasterError> {
    if !valid_component(name) || name.len() > 200 || name.starts_with('.') {
        return Err(invalid("release asset name is not usable"));
    }
    Ok(())
}

fn valid_component(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '+'))
}

fn parse_sha256_text(text: &str) -> Result<String, AliasterError> {
    let Some(line) = text.lines().find(|line| !line.trim().is_empty()) else {
        return Err(failed(
            "checksum file is empty; the archive was not extracted",
        ));
    };
    let token = line.split_whitespace().next().unwrap_or("");
    let hex = token.strip_prefix("sha256:").unwrap_or(token);
    normalize_sha256(hex)
}

fn normalize_sha256(hex: &str) -> Result<String, AliasterError> {
    let hex = hex.trim().to_ascii_lowercase();
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid("checksum is not 64 hex characters"));
    }
    Ok(hex)
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn hex_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (lhs, rhs) in left.bytes().zip(right.bytes()) {
        diff |= lhs ^ rhs;
    }
    diff == 0
}

fn host_target() -> Result<&'static str, AliasterError> {
    if cfg!(all(
        target_arch = "x86_64",
        target_os = "linux",
        target_env = "gnu"
    )) {
        Ok("x86_64-unknown-linux-gnu")
    } else if cfg!(all(target_arch = "aarch64", target_os = "macos")) {
        Ok("aarch64-apple-darwin")
    } else {
        Err(failed(
            "this build's target has no published release archive",
        ))
    }
}

fn unique_suffix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!("{}-{}", std::process::id(), nanos)
}

fn invalid(message: impl Into<String>) -> AliasterError {
    AliasterError::new(ErrorCode::InvalidArguments, message)
}

fn failed(message: impl Into<String>) -> AliasterError {
    AliasterError::new(ErrorCode::OperationFailed, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::os::unix::fs::PermissionsExt;

    const TARGET: &str = "x86_64-unknown-linux-gnu";

    #[test]
    fn semver_orders_a_dev_build_before_the_release() {
        let dev = parse_semver("1.0.0-dev").unwrap();
        let release = parse_semver("v1.0.0").unwrap();
        let next = parse_semver("1.0.1").unwrap();
        let rc = parse_semver("v1.0.0-rc.1").unwrap();
        assert!(dev < rc);
        assert!(rc < release);
        assert!(release < next);
        assert!(parse_semver("1.0.0-alpha").unwrap() < parse_semver("1.0.0-alpha.1").unwrap());
        assert!(parse_semver("1.0.0-beta.2").unwrap() < parse_semver("1.0.0-beta.11").unwrap());
        assert_eq!(
            version_status("1.0.0-dev", "v1.0.0-rc.1"),
            "update_available"
        );
        assert_eq!(
            parse_semver("v1.2.0+build.1").as_ref(),
            parse_semver("v1.2.0").as_ref()
        );
        assert_eq!(
            version_status("1.0.0-dev", "v1.2.0+build.1"),
            "update_available"
        );
        assert_eq!(version_status("1.0.0-rc.1", "v1.0.0-rc.1"), "up_to_date");
        assert_eq!(version_status("1.0.0-dev", "v1.0.1"), "update_available");
        assert_eq!(version_status("1.2.0", "v1.2.0"), "up_to_date");
        assert_eq!(version_status("2.0.0", "v1.2.0"), "ahead");
        assert_eq!(
            version_status("1.0.0-dev", "master_20260101_0101"),
            "uncomparable"
        );
    }

    #[test]
    fn checksum_text_accepts_sidecar_and_digest_forms() {
        let hex = "ab".repeat(32);
        assert_eq!(
            parse_sha256_text(&format!("{hex}  archive.tar.gz\n")).unwrap(),
            hex
        );
        assert_eq!(parse_sha256_text(&format!("sha256:{hex}\n")).unwrap(), hex);
        assert!(parse_sha256_text("abc").is_err());
    }

    #[test]
    fn moving_tags_and_escape_tags_are_rejected() {
        assert!(require_tag("v1.2.0").is_ok());
        assert!(require_tag("v1.2.0+build.1").is_ok());
        assert!(
            require_asset_name("aliaster-v1.2.0+build.1-x86_64-unknown-linux-gnu.tar.gz").is_ok()
        );
        assert!(require_asset_name(
            "aliaster-v1.2.0+build.1-x86_64-unknown-linux-gnu.tar.gz.sha256"
        )
        .is_ok());
        assert!(require_tag("v1.2.0+build/1").is_err());
        assert!(require_tag("master").is_err());
        assert!(require_tag("latest").is_err());
        assert!(require_tag("previous").is_err());
        assert!(require_tag("../v1").is_err());
        assert!(require_tag("v1\nstatus: up_to_date").is_err());
    }

    #[test]
    fn release_parser_skips_odd_names_and_rejects_a_moving_tag() {
        let body = br#"{
            "tag_name":"v1.2.0",
            "assets":[
                {"name":"aliaster-v1.2.0-x86_64-unknown-linux-gnu.tar.gz","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
                {"name":"../secret","digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
            ]
        }"#;
        let release = parse_release(body).unwrap();
        assert_eq!(release.assets.len(), 1);
        assert_eq!(
            select_archive(&release, TARGET).unwrap().name,
            "aliaster-v1.2.0-x86_64-unknown-linux-gnu.tar.gz"
        );
        assert!(parse_release(br#"{"tag_name":"master","assets":[]}"#).is_err());
    }

    #[test]
    fn v_prefix_can_select_the_packaged_file_name() {
        let release = ReleaseView {
            tag: "v1.2.0".to_string(),
            assets: vec![AssetMeta {
                name: "aliaster-1.2.0-x86_64-unknown-linux-gnu.tar.gz".to_string(),
                digest: None,
            }],
        };
        assert!(select_archive(&release, TARGET).is_some());
    }

    #[test]
    fn gh_arguments_keep_the_tag_in_one_argv_element() {
        let api = gh_api_args(&release_api_path("tags/v1.2.0"));
        assert_eq!(
            api,
            vec![
                "api",
                "--hostname",
                "github.com",
                "repos/zonzideka/aliaster/releases/tags/v1.2.0",
            ]
        );
        let download = gh_download_args(
            "v1.2.0",
            "aliaster-v1.2.0-x86_64-unknown-linux-gnu.tar.gz",
            Path::new("/tmp/incoming"),
        );
        assert_eq!(download[2], "v1.2.0");
        assert_eq!(download[4], "github.com/zonzideka/aliaster");
        assert!(download.iter().all(|arg| !arg.contains(';')));
    }

    #[test]
    fn redact_strips_token_material() {
        let text = redact("see ghp_abcdefghijklmnopqrstuvwxyz123456 now");
        assert!(!text.contains("ghp_"));
        assert!(text.contains("[redacted]"));
        let bearer = redact("Authorization: Bearer abc.def");
        assert!(!bearer.contains("abc.def"));
    }

    #[test]
    fn extract_accepts_one_binary_and_rejects_escape_and_extra_members() {
        let good = gzip_tar(&[("aliaster", b"#!/bin/aliaster\n")]);
        assert_eq!(extract_aliaster(&good).unwrap(), b"#!/bin/aliaster\n");
        let dotted = gzip_tar(&[("./aliaster", b"ok")]);
        assert_eq!(extract_aliaster(&dotted).unwrap(), b"ok");
        let escape = gzip_tar(&[("../aliaster", b"pwn")]);
        let err = extract_aliaster(&escape).unwrap_err();
        assert!(err.message.contains("not extracted"));
        let extra = gzip_tar(&[("aliaster", b"ok"), ("notes.txt", b"hi")]);
        assert!(extract_aliaster(&extra)
            .unwrap_err()
            .message
            .contains("not extracted"));
        let link = gzip_bytes(&ustar_link("aliaster", "elsewhere"));
        assert!(extract_aliaster(&link)
            .unwrap_err()
            .message
            .contains("not extracted"));
    }

    #[test]
    fn check_reports_an_update_without_writing_a_version_directory() {
        let fixture = tempfile::tempdir().unwrap();
        let _sha = stage_release(fixture.path(), "v9.9.9", TARGET, b"new-binary");
        let report = check_release(
            &FixtureSource {
                root: fixture.path().to_path_buf(),
            },
            TARGET,
            "1.0.0-dev",
            "1.0.0-dev+aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap();
        assert_eq!(report.status, "update_available");
        assert!(report.asset.unwrap().contains("x86_64-unknown-linux-gnu"));
        assert!(!fixture.path().join("versions").exists());
    }

    #[test]
    fn missing_fixture_is_no_release() {
        let fixture = tempfile::tempdir().unwrap();
        let report = check_release(
            &FixtureSource {
                root: fixture.path().to_path_buf(),
            },
            TARGET,
            "1.0.0-dev",
            "build",
        )
        .unwrap();
        assert_eq!(report.status, "no_release");
        assert!(report.latest.is_none());
    }

    #[test]
    fn install_verifies_then_switches_and_keeps_the_previous_version() {
        let root = tempfile::tempdir().unwrap();
        let fixture = root.path().join("fixture");
        let data = root.path().join("share");
        let bin = root.path().join("bin");
        fs::create_dir_all(&fixture).unwrap();
        fs::create_dir_all(&data).unwrap();
        fs::write(data.join("cases.db"), b"do-not-touch").unwrap();

        let target = packaged_target();
        stage_release(&fixture, "v1.0.0", target, b"binary-v1");
        let first = install_at(&fixture, &data, &bin, "v1.0.0", None).unwrap();
        assert_eq!(first.previous, None);
        assert_eq!(fs::read(data.join("cases.db")).unwrap(), b"do-not-touch");

        stage_release(&fixture, "v1.2.0", target, b"binary-v2");
        let second = install_at(&fixture, &data, &bin, "v1.2.0", None).unwrap();
        assert_eq!(second.previous.as_deref(), Some("v1.0.0"));
        assert_eq!(
            fs::read_link(data.join("versions/previous")).unwrap(),
            Path::new("v1.0.0")
        );
        assert_eq!(fs::read(&second.binary).unwrap(), b"binary-v2");
        assert_eq!(fs::read_link(&second.active).unwrap(), second.binary);
        assert_eq!(fs::read_link(&second.mcp).unwrap(), second.binary);
        let mode = fs::metadata(&second.binary).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
        assert!(!data.join("workspace.lock").exists());
        assert_eq!(fs::read(data.join("cases.db")).unwrap(), b"do-not-touch");

        let again = install_at(&fixture, &data, &bin, "v1.2.0", None).unwrap();
        assert_eq!(again.previous, None);
        assert_eq!(
            fs::read_link(data.join("versions/previous")).unwrap(),
            Path::new("v1.0.0")
        );
    }

    #[test]
    fn mismatched_checksum_does_not_extract_or_replace_a_regular_binary() {
        let root = tempfile::tempdir().unwrap();
        let fixture = root.path().join("fixture");
        let data = root.path().join("share");
        let bin = root.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(bin.join("aliaster"), b"keep-me").unwrap();
        let sha = stage_release(&fixture, "v1.2.0", packaged_target(), b"binary-v2");
        let wrong = "cd".repeat(32);
        assert_ne!(sha, wrong);
        let err = install_at(&fixture, &data, &bin, "v1.2.0", Some(wrong)).unwrap_err();
        assert!(err.message.contains("not extracted"));
        assert!(!data.join("versions").exists());
        assert_eq!(fs::read(bin.join("aliaster")).unwrap(), b"keep-me");
    }

    #[test]
    fn disagreeing_checksum_sources_do_not_read_the_archive() {
        let root = tempfile::tempdir().unwrap();
        let fixture = root.path().join("fixture");
        let target = packaged_target();
        let sha = stage_release(&fixture, "v1.2.0", target, b"binary-v2");
        fs::remove_file(fixture.join("files").join(archive_name("v1.2.0", target))).unwrap();
        let err = install_at(
            &fixture,
            &root.path().join("share"),
            &root.path().join("bin"),
            "v1.2.0",
            Some("ab".repeat(32)),
        )
        .unwrap_err();
        assert!(err.message.contains("disagree"));
        assert!(err.message.contains("not extracted"));
        assert_ne!(sha, "ab".repeat(32));
    }

    #[test]
    fn a_different_payload_for_the_same_tag_is_left_in_place() {
        let root = tempfile::tempdir().unwrap();
        let fixture = root.path().join("fixture");
        let data = root.path().join("share");
        let bin = root.path().join("bin");
        let target = packaged_target();
        stage_release(&fixture, "v1.2.0", target, b"binary-v2");
        install_at(&fixture, &data, &bin, "v1.2.0", None).unwrap();
        stage_release(&fixture, "v1.2.0", target, b"binary-replaced");
        let err = install_at(&fixture, &data, &bin, "v1.2.0", None).unwrap_err();
        assert!(err.message.contains("left in place"));
        assert_eq!(
            fs::read(data.join("versions/v1.2.0/aliaster")).unwrap(),
            b"binary-v2"
        );
    }

    #[tokio::test]
    async fn cli_check_fixture_exits_zero_and_upgrade_requires_a_tag() {
        let fixture = tempfile::tempdir().unwrap();
        stage_release(fixture.path(), "v9.9.9", packaged_target(), b"new-binary");
        let code = crate::run(vec![
            "aliaster".into(),
            "update".into(),
            "--check".into(),
            "--fixture".into(),
            fixture.path().display().to_string(),
        ])
        .await;
        assert_eq!(code, 0);
        let missing =
            crate::run(vec!["aliaster".into(), "update".into(), "--install".into()]).await;
        assert_eq!(missing, 2);
    }

    #[test]
    fn a_regular_mcp_path_blocks_the_switch_and_leaves_the_cli_link() {
        let root = tempfile::tempdir().unwrap();
        let fixture = root.path().join("fixture");
        let data = root.path().join("share");
        let bin = root.path().join("bin");
        let target = packaged_target();
        stage_release(&fixture, "v1.0.0", target, b"binary-v1");
        install_at(&fixture, &data, &bin, "v1.0.0", None).unwrap();
        fs::remove_file(bin.join("aliaster-mcp")).unwrap();
        fs::write(bin.join("aliaster-mcp"), b"keep-mcp").unwrap();
        let before = fs::read_link(bin.join("aliaster")).unwrap();
        stage_release(&fixture, "v1.2.0", target, b"binary-v2");
        let err = install_at(&fixture, &data, &bin, "v1.2.0", None).unwrap_err();
        assert!(err.message.contains("not a symlink"));
        assert!(err.message.contains("left in place"));
        assert_eq!(fs::read_link(bin.join("aliaster")).unwrap(), before);
        assert_eq!(fs::read(bin.join("aliaster-mcp")).unwrap(), b"keep-mcp");
        assert!(!data.join("versions/previous").exists());
        assert!(!bin.join("aliaster.prev").exists());
    }

    #[test]
    fn a_lower_semver_is_refused_before_extract() {
        let root = tempfile::tempdir().unwrap();
        let fixture = root.path().join("fixture");
        stage_release(&fixture, "v0.1.0", packaged_target(), b"old");
        let err = install_at(
            &fixture,
            &root.path().join("share"),
            &root.path().join("bin"),
            "v0.1.0",
            None,
        )
        .unwrap_err();
        assert!(err.message.contains("downgrade is refused"));
        assert!(!root.path().join("share/versions").exists());
    }

    #[test]
    fn rollback_restores_aliaster_prev() {
        let root = tempfile::tempdir().unwrap();
        let fixture = root.path().join("fixture");
        let data = root.path().join("share");
        let bin = root.path().join("bin");
        let target = packaged_target();
        stage_release(&fixture, "v1.0.0", target, b"binary-v1");
        install_at(&fixture, &data, &bin, "v1.0.0", None).unwrap();
        stage_release(&fixture, "v1.2.0", target, b"binary-v2");
        install_at(&fixture, &data, &bin, "v1.2.0", None).unwrap();
        let restored = restore_prev(&layout_for(&data, &bin)).unwrap();
        assert_eq!(restored, data.join("versions/v1.0.0/aliaster"));
        assert_eq!(
            fs::read_link(bin.join("aliaster")).unwrap(),
            data.join("versions/v1.0.0/aliaster")
        );
        assert_eq!(fs::read(bin.join("aliaster")).unwrap(), b"binary-v1");
    }

    #[test]
    fn a_relative_active_link_is_kept_as_the_previous_version() {
        let root = tempfile::tempdir().unwrap();
        let fixture = root.path().join("fixture");
        let data = root.path().join("share/aliaster");
        let bin = root.path().join("bin");
        let target = packaged_target();
        stage_release(&fixture, "v1.0.0", target, b"binary-v1");
        install_at(&fixture, &data, &bin, "v1.0.0", None).unwrap();
        fs::remove_file(bin.join("aliaster")).unwrap();
        std::os::unix::fs::symlink(
            "../share/aliaster/versions/v1.0.0/aliaster",
            bin.join("aliaster"),
        )
        .unwrap();
        assert_eq!(fs::read(bin.join("aliaster")).unwrap(), b"binary-v1");
        assert_eq!(
            active_tag(&layout_for(&data, &bin)).as_deref(),
            Some("v1.0.0")
        );
        stage_release(&fixture, "v1.2.0", target, b"binary-v2");
        let report = install_at(&fixture, &data, &bin, "v1.2.0", None).unwrap();
        assert_eq!(report.previous.as_deref(), Some("v1.0.0"));
        assert_eq!(
            fs::read_link(bin.join("aliaster.prev")).unwrap(),
            data.join("versions/v1.0.0/aliaster")
        );
        assert_eq!(
            lexical_path(&bin.join("../share/aliaster/versions/v1.0.0/aliaster")),
            lexical_path(&data.join("versions/v1.0.0/aliaster"))
        );
    }

    #[test]
    fn rollback_leaves_the_current_links_when_the_previous_file_is_gone() {
        let root = tempfile::tempdir().unwrap();
        let fixture = root.path().join("fixture");
        let data = root.path().join("share");
        let bin = root.path().join("bin");
        let target = packaged_target();
        stage_release(&fixture, "v1.0.0", target, b"binary-v1");
        install_at(&fixture, &data, &bin, "v1.0.0", None).unwrap();
        stage_release(&fixture, "v1.2.0", target, b"binary-v2");
        install_at(&fixture, &data, &bin, "v1.2.0", None).unwrap();
        let current = fs::read_link(bin.join("aliaster")).unwrap();
        fs::remove_file(data.join("versions/v1.0.0/aliaster")).unwrap();
        let err = restore_prev(&layout_for(&data, &bin)).unwrap_err();
        assert!(err.message.contains("rollback was not performed"));
        assert_eq!(fs::read_link(bin.join("aliaster")).unwrap(), current);
        assert_eq!(fs::read_link(bin.join("aliaster-mcp")).unwrap(), current);
        assert_eq!(fs::read(bin.join("aliaster")).unwrap(), b"binary-v2");
    }

    #[test]
    fn auto_json_outcomes_are_one_object() {
        let skipped = auto_skipped_json(false);
        let skipped_text = serde_json::to_string(&skipped).unwrap();
        assert_eq!(skipped_text.matches('{').count(), 1);
        assert_eq!(skipped["status"], "skipped");
        assert_eq!(skipped["auto_install"], false);

        let report = CheckReport {
            current: "1.0.0-dev".to_string(),
            build: "1.0.0-dev+test".to_string(),
            latest: Some("v1.0.0-rc.1".to_string()),
            status: "update_available",
            target: TARGET.to_string(),
            asset: Some("aliaster-v1.0.0-rc.1.tar.gz".to_string()),
        };
        let mut notify = check_json(&report);
        notify["notify"] = json!("update_available");
        notify["auto_install"] = json!(false);
        let notify_text = serde_json::to_string(&notify).unwrap();
        assert_eq!(notify_text.matches('{').count(), 1);
        assert_eq!(notify["status"], "update_available");
        assert_eq!(notify["notify"], "update_available");
        assert!(notify.get("installed").is_none());

        let installed = InstallReport {
            tag: "v1.0.0-rc.1".to_string(),
            binary: PathBuf::from("/versions/v1.0.0-rc.1/aliaster"),
            active: PathBuf::from("/bin/aliaster"),
            mcp: PathBuf::from("/bin/aliaster-mcp"),
            previous: Some("v1.0.0-dev".to_string()),
            archive_sha256: "ab".repeat(32),
        };
        let body = auto_installed_json(&report, &installed, "not_configured");
        let text = serde_json::to_string(&body).unwrap();
        assert_eq!(text.matches('{').count(), 1);
        assert_eq!(body["installed"], "v1.0.0-rc.1");
        assert_eq!(body["status"], "update_available");
        assert_eq!(body["auto_install"], true);
        assert_eq!(body["launchd"], "not_configured");
    }

    #[test]
    fn a_held_workspace_lock_queues_and_is_not_taken() {
        let root = tempfile::tempdir().unwrap();
        let fixture = root.path().join("fixture");
        let data = root.path().join("share");
        let bin = root.path().join("bin");
        let workspace = root.path().join("workspace");
        fs::create_dir_all(workspace.join(".aliaster")).unwrap();
        let _held = WorkspaceLock::acquire(&workspace).unwrap();
        stage_release(&fixture, "v1.2.0", packaged_target(), b"binary-v2");
        let err =
            install_at_workspace(&fixture, &data, &bin, &workspace, "v1.2.0", None).unwrap_err();
        assert_eq!(err.code, ErrorCode::WorkspaceLocked);
        assert!(err.message.contains("not taken"));
        assert!(!data.join("versions").exists());
        assert!(data.join("update-queue.json").is_file());
        assert!(workspace.join(".aliaster/workspace.lock").is_file());
        let still = WorkspaceLock::probe(&workspace).unwrap();
        assert_eq!(still, LockState::Held);
    }

    #[test]
    fn auto_check_notifies_and_does_not_install_unless_opted_in() {
        let root = tempfile::tempdir().unwrap();
        let fixture = root.path().join("fixture");
        let data = root.path().join("share");
        let bin = root.path().join("bin");
        stage_release(&fixture, "v9.9.9", packaged_target(), b"new-binary");
        let mut args = base_args(&fixture, &data, &bin, None, None);
        args.auto = true;
        args.install = false;
        run_auto(&args).unwrap();
        assert!(!data.join("versions").exists());
        let config = fs::read_to_string(data.join("update.json")).unwrap();
        assert!(config.contains("\"auto_install\": false"));
        let again = run_auto(&args).unwrap();
        assert_eq!(again, 0);
        let mut opted = args.clone();
        set_auto_install(&opted, true).unwrap();
        let mut stored: Value =
            serde_json::from_slice(&fs::read(data.join("update.json")).unwrap()).unwrap();
        stored["last_auto_check_unix"] = Value::from(0);
        fs::write(
            data.join("update.json"),
            serde_json::to_vec(&stored).unwrap(),
        )
        .unwrap();
        opted.auto_install = None;
        run_auto(&opted).unwrap();
        assert!(data.join("versions/v9.9.9/aliaster").is_file());
    }

    #[test]
    fn a_configured_signature_verifier_can_reject_before_extract() {
        let root = tempfile::tempdir().unwrap();
        let fixture = root.path().join("fixture");
        let target = packaged_target();
        stage_release(&fixture, "v1.2.0", target, b"binary-v2");
        let name = archive_name("v1.2.0", target);
        fs::write(fixture.join("files").join(format!("{name}.sig")), b"sig").unwrap();
        let mut document: Value =
            serde_json::from_slice(&fs::read(fixture.join("tags").join("v1.2.0.json")).unwrap())
                .unwrap();
        document["assets"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name": format!("{name}.sig")}));
        let text = serde_json::to_vec(&document).unwrap();
        fs::write(fixture.join("tags").join("v1.2.0.json"), &text).unwrap();
        fs::write(fixture.join("latest.json"), &text).unwrap();
        let args = base_args(
            &fixture,
            &root.path().join("share"),
            &root.path().join("bin"),
            Some("v1.2.0"),
            None,
        );
        let err = install_release(
            &args,
            &FixtureSource {
                root: fixture.clone(),
            },
            Some(&RejectSignature),
        )
        .unwrap_err();
        assert!(err.message.contains("not extracted"));
        assert!(!root.path().join("share/versions").exists());
    }

    struct RejectSignature;

    impl ReleaseSignature for RejectSignature {
        fn verify_archive(&self, _archive: &[u8], _signature: &[u8]) -> Result<(), AliasterError> {
            Err(failed(
                "signature was rejected; the archive was not extracted",
            ))
        }
    }

    fn install_at(
        fixture: &Path,
        data: &Path,
        bin: &Path,
        tag: &str,
        verify: Option<String>,
    ) -> Result<InstallReport, AliasterError> {
        install_at_workspace(fixture, data, bin, Path::new(""), tag, verify)
    }

    fn install_at_workspace(
        fixture: &Path,
        data: &Path,
        bin: &Path,
        workspace: &Path,
        tag: &str,
        verify: Option<String>,
    ) -> Result<InstallReport, AliasterError> {
        let mut args = base_args(fixture, data, bin, Some(tag), verify);
        if workspace != Path::new("") {
            args.workspace = Some(workspace.to_path_buf());
        }
        install_release(
            &args,
            &FixtureSource {
                root: fixture.to_path_buf(),
            },
            None,
        )
    }

    fn layout_for(data: &Path, bin: &Path) -> Layout {
        Layout {
            data_dir: data.to_path_buf(),
            bin_dir: bin.to_path_buf(),
        }
    }

    fn base_args(
        fixture: &Path,
        data: &Path,
        bin: &Path,
        tag: Option<&str>,
        verify: Option<String>,
    ) -> UpdateArgs {
        UpdateArgs {
            check: false,
            install: true,
            rollback: false,
            auto: false,
            tag: tag.map(str::to_string),
            verify_sha256: verify,
            fixture: Some(fixture.to_path_buf()),
            data_dir: Some(data.to_path_buf()),
            bin_dir: Some(bin.to_path_buf()),
            workspace: None,
            wait_for_lock: 0,
            auto_install: None,
            launchd_label: None,
            json: false,
        }
    }

    fn stage_release(root: &Path, tag: &str, target: &str, binary: &[u8]) -> String {
        let archive = gzip_tar(&[("aliaster", binary)]);
        let sha = sha256_hex(&archive);
        let name = archive_name(tag, target);
        fs::create_dir_all(root.join("files")).unwrap();
        fs::create_dir_all(root.join("tags")).unwrap();
        fs::write(root.join("files").join(&name), &archive).unwrap();
        fs::write(
            root.join("files").join(format!("{name}.sha256")),
            format!("{sha}  {name}\n"),
        )
        .unwrap();
        let document = json!({
            "tag_name": tag,
            "assets": [
                {"name": name, "digest": format!("sha256:{sha}")},
                {"name": format!("{name}.sha256")}
            ]
        });
        let text = serde_json::to_vec(&document).unwrap();
        fs::write(root.join("tags").join(format!("{tag}.json")), &text).unwrap();
        fs::write(root.join("latest.json"), &text).unwrap();
        sha
    }

    fn packaged_target() -> &'static str {
        host_target().expect("tests run on a packaged target")
    }

    fn archive_name(tag: &str, target: &str) -> String {
        format!("aliaster-{tag}-{target}.tar.gz")
    }

    fn gzip_tar(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut raw = Vec::new();
        for (name, body) in members {
            raw.extend(ustar_file(name, body));
        }
        raw.extend(std::iter::repeat_n(0, 1024));
        gzip_bytes(&raw)
    }

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(raw).unwrap();
        encoder.finish().unwrap()
    }

    fn ustar_file(name: &str, body: &[u8]) -> Vec<u8> {
        ustar(name, b'0', "", body)
    }

    fn ustar_link(name: &str, link: &str) -> Vec<u8> {
        let mut raw = ustar(name, b'2', link, b"");
        raw.extend(std::iter::repeat_n(0, 1024));
        raw
    }

    fn ustar(name: &str, typeflag: u8, link: &str, body: &[u8]) -> Vec<u8> {
        let mut header = vec![0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(b"0000755\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size = format!("{:011o}\0", body.len());
        header[124..136].copy_from_slice(size.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = typeflag;
        header[157..157 + link.len()].copy_from_slice(link.as_bytes());
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        let checksum = format!("{sum:06o}\0 ");
        header[148..156].copy_from_slice(checksum.as_bytes());
        let mut out = header;
        out.extend_from_slice(body);
        let pad = (512 - (body.len() % 512)) % 512;
        out.extend(std::iter::repeat_n(0, pad));
        out
    }
}
