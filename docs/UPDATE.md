# Binary self-update

Owner decision 2026-12-01: this command is a 1.0 release blocker. A release tag is still not approved. This note is the design of `aliaster update`. It does not approve a tag, a GitHub Release, or a live install on the operator Mac.

`aliaster update` does not run at startup. It does not open `cases.db`. It does not register an MCP tool. The catalog stays the four mail tools. `aliaster rollback` remains the database rollback. Switching the binary does not open a workspace. A newly installed binary stays off `VERIFIED_OPEN` until `aliaster verify`.

## Source and private-repo auth

The live source is the private repository `github.com/zonzideka/aliaster`. Metadata requests pass `--hostname github.com`. Archive downloads pass that same host in `--repo`. The child `gh` process also sets `GH_HOST=github.com`, so an Enterprise `GH_HOST` in the parent environment does not fetch a different host. The client is the `gh` binary already logged in on the machine. There is no token flag, no token environment variable read by this command, and no shell. `gh` is invoked with `GH_PROMPT_DISABLED=1` and `GH_NO_UPDATE_NOTIFIER=1`. The tag is one argv element. Moving names are rejected before any request: `main`, `master`, `head`, `develop`, `latest`, and `previous`.

A failed `gh` line is redacted before it is printed. The redacted prefixes are `ghp_`, `gho_`, `github_pat_`, `Bearer `, and `bearer `. The remainder of that token, up to whitespace, is replaced with `[redacted]`.

`--fixture <dir>` is a local double for tests. It reads `latest.json`, `tags/<tag>.json`, and `files/<asset>` from that directory. It does not contact GitHub, does not follow a URL, and does not read a symlink.

The archive name is `aliaster-<tag>-<target>.tar.gz`. A leading `v` on the tag may be omitted in the file name. The packaged targets are `x86_64-unknown-linux-gnu` and `aarch64-apple-darwin`.

## Semver, pre-release, and no downgrade

Comparison follows SemVer precedence. A leading `v` is ignored, and `+` build metadata is ignored. A tag and its archive name may contain that `+`. `/` and other path characters stay rejected. `1.0.0-dev` is less than `v1.0.0-rc.1`, which is less than `v1.0.0`, which is less than `1.0.1`. Pre-release identifiers are compared one dot-separated field at a time: numbers numerically, text lexicographically, and a number before text. A release is greater than the same numbers with any pre-release. A tag that is not SemVer is `uncomparable`.

`--check` reports `update_available`, `up_to_date`, `ahead`, `uncomparable`, or `no_release`. It does not install.

`--install` compares the requested tag with this package's version (`CARGO_PKG_VERSION`, currently `1.0.0-dev`) before the archive is fetched. A lower tag is refused with `downgrade is refused; the archive was not extracted`. A tag that does not parse as `MAJOR.MINOR.PATCH` with an optional pre-release suffix is refused with `a downgrade cannot be ruled out`. Equal versions may be reinstalled only when the bytes already on disk match. `--rollback` may return to an older binary. It does not apply this rule.

## SHA-256 and the signature extension point

SHA-256 is mandatory. The expected digest comes from `--verify-sha256`, the asset `digest` (`sha256:` plus 64 hex digits), or a sibling `<asset>.sha256` file. If more than one of those is present, they must agree before the archive is read. The archive bytes are then hashed. A mismatch is `checksum did not match; the archive was not extracted`. Comparison of the hex is constant-time. The archive is at most 20 MB. Extraction accepts one regular file named `aliaster`, under 15 MB, and rejects `..`, extra members, and symlinks.

A signature is optional. `ReleaseSignature::verify_archive` is the extension point. The CLI passes no verifier. A missing `.sig` asset is success. A `.sig` asset with no verifier configured is also success: this build does not require a signature and does not invent a signature scheme. A future verifier, if one is passed and a `.sig` asset exists, must accept the archive before extraction.

## Atomic replace, `.prev`, and `--rollback`

The versioned file is `$XDG_DATA_HOME/aliaster/versions/<tag>/aliaster`, or `~/.local/share/aliaster/versions/<tag>/aliaster`. It is created at mode `0755` by writing a temporary file in that directory and renaming it into place. A tag directory that already holds different bytes is left in place.

`~/.local/bin/aliaster` and `~/.local/bin/aliaster-mcp` are replaced only when the path is missing or is already a symlink. Both destinations, plus `aliaster.prev` and `versions/previous` when the tag changes, are checked before any of them is changed. A later failure restores the links that already moved. The replacement is a temporary symlink plus `rename`. When the active tag changes, `aliaster.prev` in that bin directory becomes a symlink to the previous versioned binary, and `versions/previous` becomes a relative symlink to the old tag. The current tag is read from the `aliaster` symlink after `.` and `..` are removed, so a relative link such as `../share/aliaster/versions/<tag>/aliaster` is still the previous version.

`aliaster update --rollback` reads `aliaster.prev`, resolves it against the bin directory, and continues only when that path is an executable regular file. It then points `aliaster` and `aliaster-mcp` at that binary, and points `aliaster.prev` at the binary that was just current. A missing link, a missing file, a symlink, or a file that is not executable refuses and leaves the current links in place. This is not `aliaster rollback`.

## launchd

A restart runs only when a label is configured: `--launchd-label` on this invocation, or `launchd_label` already stored in `update.json` during `--auto` install. The label uses the same character rules as a tag. On macOS the command is `launchctl kickstart -k gui/<uid>/<label>` with the label as its own argument. On any other host the install still succeeds, and stderr says the service was not restarted. This command does not call `launchctl` on Linux.

## CLI

Exactly one of these modes:

| Invocation | Effect |
| --- | --- |
| `aliaster update --check` | Read the latest release. Do not download the binary. |
| `aliaster update --install --tag <tag>` | Install that tag after the checks above. `--tag` is required. |
| `aliaster update --rollback` | Restore `aliaster.prev`. |
| `aliaster update --auto` | Interval check. Notify, or install when opted in. |
| `aliaster update --auto-install true\|false` | Write the opt-in. Do not install. |

Other flags: `--verify-sha256`, `--fixture`, `--data-dir`, `--bin-dir`, `--workspace`, `--wait-for-lock`, `--launchd-label`, `--json`. `--json` prints one object on stdout. `--auto --json` is also one object: a skip, a notify-only check, or a check merged with the install result. Human output is `key: value` lines. The process that ran the command is still the old binary. `aliaster mcp install` records `current_exe()`, which may be a versioned path. After install or rollback, rerun `aliaster mcp install` with the new binary and restart the client. A new binary stays off `VERIFIED_OPEN` until `aliaster verify`.

## Auto-check

`update.json` lives in the data directory at mode `0600`. Defaults: `check_interval_secs` 86400, `auto_install` false, `launchd_label` null, `last_auto_check_unix` null. The default is notify-only. Auto-install is opt-in.

`--auto` skips when the last recorded check is inside the interval (`status: skipped`). Otherwise it checks, records the timestamp, and, when an update exists and `auto_install` is false, prints `notify: update_available` and does not install. `--auto-install true` is what turns the next due `--auto` into an install. An explicit `--check` always checks. It does not consult the interval and it does not install.

## Lock

`--check` does not open, probe, or create `workspace.lock`. It is a lock-free read.

`--install` and `--rollback` take a workspace only through `--workspace`. The lock file is `<workspace>/.aliaster/workspace.lock`. The command calls `WorkspaceLock::probe`. It never calls `WorkspaceLock::acquire`, so it cannot steal a lock held by Cursor or by another writer.

`--wait-for-lock 0` (the default) refuses immediately when the probe says the lock is held. A positive value polls about every 200 ms until the lock is free or the wait expires, and still never acquires it. A held lock writes `update-queue.json` in the data directory (`tag`, `state: queued`, `reason: workspace_locked`) and returns `ERROR [workspace_locked]`. The message says the lock was not taken. The archive is not extracted and the version directory is not created. The existing lock file is left as it was.
