//! Hold a secret-store lock until stdin closes.
//!
//! `aliaster-secrets-lock-helper <workspace> both|secrets`

use aliaster_secrets::{SecretLocks, SecretsFileLock};
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(workspace) = args.next() else {
        eprintln!("usage: aliaster-secrets-lock-helper <workspace> both|secrets");
        return ExitCode::from(2);
    };
    let mode = args.next().unwrap_or_else(|| "both".to_string());
    let workspace = Path::new(&workspace);
    match mode.as_str() {
        "both" => match SecretLocks::acquire(workspace) {
            Ok(locks) => hold(locks),
            Err(err) => fail(&err),
        },
        "secrets" => match SecretsFileLock::acquire(workspace) {
            Ok(lock) => hold(lock),
            Err(err) => fail(&err),
        },
        _ => {
            eprintln!("unknown lock mode");
            ExitCode::from(2)
        }
    }
}

fn hold<T>(guard: T) -> ExitCode {
    let mut stdout = io::stdout();
    if writeln!(stdout, "locked").is_err() || stdout.flush().is_err() {
        return ExitCode::from(1);
    }
    let mut sink = Vec::new();
    let _ = io::stdin().read_to_end(&mut sink);
    drop(guard);
    ExitCode::SUCCESS
}

fn fail(err: &aliaster_core::AliasterError) -> ExitCode {
    eprintln!("{err}");
    ExitCode::from(err.code.process_exit_code() as u8)
}
