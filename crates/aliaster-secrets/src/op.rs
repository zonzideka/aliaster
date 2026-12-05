//! 1Password CLI (`op read`) secret source.
//!
//! `op run -- aliaster` is a process wrapper for the future CLI. This crate
//! resolves `op://` references by invoking `op read` and never logs the
//! command output. Tests inject [`OpReader`] and do not spawn `op`.

use crate::messages::{CREDENTIAL_FILE_MAX_BYTES, OP_FAILED, OP_INVALID};
use aliaster_core::{AliasterError, ErrorCode};
use std::ffi::OsString;
use std::process::Command;
use zeroize::Zeroizing;

pub trait OpReader: Send + Sync {
    fn read_reference(&self, reference: &str) -> Result<Zeroizing<Vec<u8>>, AliasterError>;
}

#[derive(Debug, Clone)]
pub struct OpCli {
    program: OsString,
}

impl Default for OpCli {
    fn default() -> Self {
        Self::new()
    }
}

impl OpCli {
    pub fn new() -> Self {
        Self {
            program: OsString::from("op"),
        }
    }

    pub fn with_program(program: impl Into<OsString>) -> Self {
        Self {
            program: program.into(),
        }
    }

    /// Argv for `op read --no-newline <reference>`. Does not spawn a process.
    pub fn read_args(&self, reference: &str) -> Result<Vec<OsString>, AliasterError> {
        validate_reference(reference)?;
        Ok(vec![
            self.program.clone(),
            OsString::from("read"),
            OsString::from("--no-newline"),
            OsString::from(reference),
        ])
    }

    pub fn command(&self, reference: &str) -> Result<Command, AliasterError> {
        let args = self.read_args(reference)?;
        let mut command = Command::new(&args[0]);
        command.args(&args[1..]);
        Ok(command)
    }
}

impl OpReader for OpCli {
    fn read_reference(&self, reference: &str) -> Result<Zeroizing<Vec<u8>>, AliasterError> {
        let output = self.command(reference)?.output().map_err(|_| op_failed())?;
        if !output.status.success() || output.stdout.len() as u64 > CREDENTIAL_FILE_MAX_BYTES {
            return Err(op_failed());
        }
        Ok(Zeroizing::new(output.stdout))
    }
}

pub fn validate_reference(reference: &str) -> Result<(), AliasterError> {
    let text = reference.trim();
    if text.starts_with("op://")
        && text.len() <= 512
        && !text.chars().any(|ch| ch.is_whitespace())
        && text.bytes().all(|byte| byte.is_ascii())
    {
        Ok(())
    } else {
        Err(AliasterError::new(
            ErrorCode::IdentityConfigError,
            OP_INVALID,
        ))
    }
}

fn op_failed() -> AliasterError {
    AliasterError::new(ErrorCode::IdentityConfigError, OP_FAILED)
}
