//! Hold `<workspace>/.aliaster/workspace.lock` until stdin closes.
//! Prints `locked` after the flock is acquired. Test helper only.

use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(workspace) = args.next() else {
        eprintln!("usage: aliaster-store-lock-helper <workspace>");
        return ExitCode::from(2);
    };
    let lock = match aliaster_store::WorkspaceLock::acquire(Path::new(&workspace)) {
        Ok(lock) => lock,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(err.code.process_exit_code() as u8);
        }
    };
    let mut stdout = io::stdout();
    if writeln!(stdout, "locked").is_err() || stdout.flush().is_err() {
        return ExitCode::from(1);
    }
    let mut sink = Vec::new();
    let _ = io::stdin().read_to_end(&mut sink);
    drop(lock);
    ExitCode::SUCCESS
}
