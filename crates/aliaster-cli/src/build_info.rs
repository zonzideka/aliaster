//! Compile-time provenance injected by `build.rs`.

use aliaster_store::BinaryBuild;

/// `aliaster 1.0.0-dev (<build_id> <utc-timestamp> compat=v1 schema=v3)`
pub fn version_line() -> String {
    let compat = env!("ALIASTER_WORKSPACE_COMPAT_VERSION");
    let schema = env!("ALIASTER_SCHEMA_VERSION");
    debug_assert_eq!(compat, aliaster_core::WORKSPACE_COMPAT_VERSION_STR);
    debug_assert_eq!(schema, aliaster_core::CASES_SCHEMA_VERSION_STR);
    format!(
        "aliaster {} ({} {} compat=v{} schema=v{})",
        env!("CARGO_PKG_VERSION"),
        env!("ALIASTER_BUILD_ID"),
        env!("ALIASTER_BUILD_TIMESTAMP"),
        compat,
        schema,
    )
}

pub fn binary_build() -> BinaryBuild {
    BinaryBuild::compose(
        env!("CARGO_PKG_VERSION"),
        env!("ALIASTER_GIT_SHA"),
        env!("ALIASTER_TREE_DIRTY_DIGEST"),
        env!("ALIASTER_BUILD_TIMESTAMP"),
        env!("ALIASTER_WORKSPACE_COMPAT_VERSION")
            .parse()
            .expect("compat version is a number"),
    )
}

#[cfg(test)]
mod tests {
    use super::version_line;

    #[test]
    fn version_line_matches_m0_contract() {
        let line = version_line();
        let rest = line
            .strip_prefix("aliaster 1.0.0-dev (")
            .and_then(|body| body.strip_suffix(')'))
            .expect("version wrapper");
        let mut parts = rest.split(' ');
        let build_id = parts.next().expect("build id");
        let timestamp = parts.next().expect("timestamp");
        let compat = parts.next().expect("compat");
        let schema = parts.next().expect("schema");
        assert!(parts.next().is_none(), "unexpected extra field in {line}");

        let (version, provenance) = build_id.split_once('+').expect("build id plus");
        assert_eq!(version, "1.0.0-dev");
        let (sha, dirty) = match provenance.split_once("+dirty.") {
            Some((sha, digest)) => (sha, Some(digest)),
            None => (provenance, None),
        };
        assert_eq!(sha.len(), 40, "git sha in {build_id}");
        assert!(sha.bytes().all(|byte| byte.is_ascii_hexdigit()));
        if let Some(digest) = dirty {
            assert_eq!(digest.len(), 64, "dirty digest");
            assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
        }

        assert_eq!(timestamp.len(), 20, "{timestamp}");
        assert!(timestamp.ends_with('Z'));
        assert_eq!(&timestamp[4..5], "-");
        assert_eq!(&timestamp[10..11], "T");
        assert_eq!(compat, "compat=v1");
        assert_eq!(schema, "schema=v3");
        assert_eq!(
            env!("ALIASTER_WORKSPACE_COMPAT_VERSION"),
            aliaster_core::WORKSPACE_COMPAT_VERSION_STR
        );
        assert_eq!(
            env!("ALIASTER_SCHEMA_VERSION"),
            aliaster_core::CASES_SCHEMA_VERSION_STR
        );
    }
}
