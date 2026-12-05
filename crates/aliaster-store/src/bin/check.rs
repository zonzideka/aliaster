//! Open a workspace and exit with the startup check's process code.
//!
//! Usage: aliaster-store-check <workspace> <build-id> <compat> <purpose> [executable]
//! Purpose is `business`, `verify`, `doctor`, or `rollback`.

use aliaster_store::{exit_code_of, BinaryBuild, CaseStore, OpenOptions, StartupPurpose};
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(workspace), Some(build_id), Some(compat_text), Some(purpose_text)) =
        (args.next(), args.next(), args.next(), args.next())
    else {
        eprintln!(
            "usage: aliaster-store-check <workspace> <build-id> <compat> <purpose> [executable]"
        );
        return ExitCode::from(2);
    };
    let executable = args.next().map(PathBuf::from);
    let Ok(compat) = compat_text.parse::<u32>() else {
        eprintln!("compat version must be an integer");
        return ExitCode::from(2);
    };
    let purpose = match StartupPurpose::parse(&purpose_text) {
        Ok(purpose) => purpose,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };
    let build = match BinaryBuild::parse_build_id(&build_id, "2026-12-01T10:00:00Z", compat) {
        Ok(build) => build,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };
    let mut options = OpenOptions::new(&workspace, build).purpose(purpose);
    if let Some(path) = executable {
        options = options.executable(path);
    }
    match CaseStore::open(options) {
        Ok(_) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            let code = exit_code_of(&Err(err));
            ExitCode::from(code as u8)
        }
    }
}
