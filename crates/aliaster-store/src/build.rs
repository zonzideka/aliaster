//! Build identity passed in by the caller. The store crate does not read
//! compile-time env from the `aliaster` binary; tests and the future CLI
//! supply the pin explicitly.

use aliaster_core::{AliasterError, ErrorCode};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryBuild {
    pub version: String,
    pub git_sha: String,
    pub tree_dirty_digest: String,
    pub build_id: String,
    pub build_timestamp: String,
    pub workspace_compat_version: u32,
}

impl BinaryBuild {
    pub fn compose(
        version: &str,
        git_sha: &str,
        tree_dirty_digest: &str,
        build_timestamp: &str,
        workspace_compat_version: u32,
    ) -> Self {
        let build_id = format!("{version}+{git_sha}{tree_dirty_digest}");
        Self {
            version: version.to_string(),
            git_sha: git_sha.to_string(),
            tree_dirty_digest: tree_dirty_digest.to_string(),
            build_id,
            build_timestamp: build_timestamp.to_string(),
            workspace_compat_version,
        }
    }

    /// Parse `<version>+<40-hex-sha>` or `<version>+<40-hex-sha>+dirty.<64-hex>`.
    pub fn parse_build_id(
        build_id: &str,
        build_timestamp: &str,
        workspace_compat_version: u32,
    ) -> Result<Self, AliasterError> {
        let (version, rest) = build_id.split_once('+').ok_or_else(|| {
            AliasterError::new(ErrorCode::InvalidArguments, "build id is missing '+'")
        })?;
        let (sha, dirty) = match rest.split_once("+dirty.") {
            Some((sha, digest)) => (sha, format!("+dirty.{digest}")),
            None => (rest, String::new()),
        };
        if version.is_empty()
            || sha.len() != 40
            || !sha.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(AliasterError::new(
                ErrorCode::InvalidArguments,
                "build id git sha must be 40 hex characters",
            ));
        }
        if !dirty.is_empty() {
            let digest = dirty.trim_start_matches("+dirty.");
            if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(AliasterError::new(
                    ErrorCode::InvalidArguments,
                    "dirty build digest must be 64 hex characters",
                ));
            }
        }
        let composed = Self::compose(
            version,
            sha,
            &dirty,
            build_timestamp,
            workspace_compat_version,
        );
        if composed.build_id != build_id {
            return Err(AliasterError::new(
                ErrorCode::InvalidArguments,
                "build id does not match its parts",
            ));
        }
        Ok(composed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupPurpose {
    /// Cut over v2 databases and restamp `verified_binary_build_id`.
    Verify,
    /// Refuse a compat or build-pin mismatch. Exit code 2.
    Business,
    /// Skip the build pin. Still refuse a newer compat pin or schema.
    Doctor,
    /// Skip the build pin so a mismatched binary can downgrade.
    Rollback,
}

impl StartupPurpose {
    pub fn parse(text: &str) -> Result<Self, AliasterError> {
        match text {
            "verify" => Ok(Self::Verify),
            "business" => Ok(Self::Business),
            "doctor" => Ok(Self::Doctor),
            "rollback" => Ok(Self::Rollback),
            _ => Err(AliasterError::new(
                ErrorCode::InvalidArguments,
                "unknown startup purpose",
            )),
        }
    }

    pub fn checks_build_pin(self) -> bool {
        matches!(self, Self::Business)
    }
}
